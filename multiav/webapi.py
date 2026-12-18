import base64
import binascii
import datetime
import json
import os
import sys
import time
import traceback
from hashlib import md5, sha1, sha256
from multiprocessing import cpu_count

import web
from rwlock import RWLock

from multiav.core import AV_SPEED, PLUGIN_TYPE, CMultiAV
from multiav.enumencoder import EnumEncoder
from multiav.exceptions import CreateNetworkException, PullPluginException, StartPluginException
from multiav.reporting import (build_pagination, convert_result_rows_to_ui_datastructure, csv_cell, parse_bool,
                               plugin_type_to_string, result_has_error)
from multiav.safeconfigparserextended import SafeConfigParserExtended
from multiav.scannerstrategy import AutoScaleDockerStrategy, LocalLimitDockerStrategy, LocalNoLimitDockerStrategy

urls = (
    # web pages
    '/', 'index',
    '/upload', 'upload',
    '/about', 'about',
    '/last', 'last',
    '/search', 'search',
    '/export/csv', 'export_csv',
    '/update', 'update',
    '/system', 'system',
    # API endpoints
    '/api/v1/sample', 'api_sample',
    '/api/v1/sample/(.*)', 'api_manage_sample',
    '/api/v1/scanner', 'api_scanner'
)

app = web.application(urls, globals())
ROOT_PATH = os.path.dirname(os.path.abspath(__file__))
CURRENT_PATH = os.getcwd()
TEMPLATE_PATH = os.path.join(ROOT_PATH, 'templates')
DEFAULT_PAGE_LIMIT = 20
MAX_PAGE_LIMIT = 500

# web.py serves /static from the current working directory: check before doing any expensive docker work
if not os.path.isdir(os.path.join(CURRENT_PATH, 'static')):
    raise Exception('runserver.py must be run in the directory {0}'.format(ROOT_PATH))

# -----------------------------------------------------------------------
# MultiAV Instance
try:
    config_name = os.environ.get("MULTIAV_CONFIG", "config.cfg")
    if not os.path.isfile(config_name):
        raise FileNotFoundError("Config file {0} not found".format(os.path.abspath(config_name)))

    # initialize config parser
    parser = SafeConfigParserExtended()
    parser.optionxform = str
    parser.read(config_name)

    # initialize correct scan strategy
    scan_strategies = {
        "local-no-limit": LocalNoLimitDockerStrategy,
        "local-limit": LocalLimitDockerStrategy,
        "auto-scale": AutoScaleDockerStrategy
    }
    scan_strategy = scan_strategies[parser.gets("MULTIAV", "SCAN_STRATEGY", "local-no-limit")](parser)

    # initialize multiav instance
    CAV = CMultiAV(scan_strategy, parser, auto_start=True, auto_pull=True)

    ENABLED_SCANNERS = CAV.get_scanners_state()
except PullPluginException as e:
    print(e)
    sys.exit(2)
except StartPluginException as e:
    print(e)
    sys.exit(3)
except CreateNetworkException as e:
    print(e)
    sys.exit(4)


# -----------------------------------------------------------------------
_shared_db = None
_shared_db_lock = RWLock()
_reports_lock = RWLock()


def _get_shared_database(cfg_parser):
    """Create the database handle (and schema) once; web.py keeps one connection per thread."""
    global _shared_db
    with _shared_db_lock.writer_lock:
        if _shared_db is None:
            db = web.database(
                dbn=cfg_parser.gets("MULTIAV", "DATABASE_PLUGIN", "postgres"),
                db=cfg_parser.gets("MULTIAV", "DATABASE_NAME", "default-db"),
                user=cfg_parser.gets("MULTIAV", "DATABASE_USER", "default-user"),
                pw=cfg_parser.gets("MULTIAV", "DATABASE_PASSWORD", "default-pass"),
                host=cfg_parser.gets("MULTIAV", "DATABASE_HOST", "localhost"),
                port=int(cfg_parser.gets("MULTIAV", "DATABASE_PORT", 5432)))
            db.printing = False
            CDbSamples.create_schema_on(db)
            _shared_db = db
        return _shared_db


# -----------------------------------------------------------------------
class CDbSamples:
    def __init__(self, cfg_parser=parser):
        self.cfg_parser = cfg_parser
        self.db = _get_shared_database(cfg_parser)
        self.reports_lock = _reports_lock

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.db._unload_context(self.db._getctx())

    @staticmethod
    def create_schema_on(db):
        with db.transaction():
            try:
                db.query("""create table if not exists samples(
                                                id SERIAL NOT NULL primary key,
                                                name text,
                                                md5 text unique,
                                                sha1 text unique,
                                                sha256 text unique,
                                                size text)""")
                db.query("""create table if not exists reports(
                                                id SERIAL NOT NULL primary key,
                                                sample_id integer,
                                                infected integer,
                                                start_date text,
                                                end_date text,
                                                FOREIGN KEY(sample_id) REFERENCES samples(id) ON DELETE CASCADE)""")
                db.query("""create table if not exists scanners(
                                                id SERIAL NOT NULL primary key,
                                                name text,
                                                plugin_type integer,
                                                signature_version text,
                                                engine_version text,
                                                has_internet integer,
                                                speed text)""")
                db.query("""create table if not exists results(
                                                id SERIAL NOT NULL primary key,
                                                report_id integer,
                                                scanner_id integer,
                                                scanning boolean,
                                                queued boolean,
                                                result text,
                                                FOREIGN KEY(report_id) REFERENCES reports(id) ON DELETE CASCADE,
                                                FOREIGN KEY(scanner_id) REFERENCES scanners(id) ON DELETE CASCADE)""")
            except Exception as err1:
                print("Database schema creation failed:", err1)
                raise

    def finish_sample_report(self, report_id):
        with self.reports_lock.writer_lock:
            try:
                with self.db.transaction():
                    where = 'id = $report_id'
                    self.db.update("reports", vars={'report_id': report_id}, where=where, end_date=time.asctime())
            except Exception as e:
                print("finish_sample_report exception:")
                print(e)

    def create_sample_report(self, name, buf):
        # default values
        infected = -1

        # calculate file properties
        md5_hash = md5(buf).hexdigest()
        sha1_hash = sha1(buf).hexdigest()
        sha256_hash = sha256(buf).hexdigest()
        size = len(buf)

        try:
            with self.reports_lock.writer_lock:
                with self.db.transaction():
                    # insert sample if not exists
                    query = "INSERT INTO samples(name, md5, sha1, sha256, size) SELECT $name, $md5, $sha1, $sha256, " \
                            "$size WHERE NOT EXISTS(SELECT 1 FROM samples WHERE sha256 = $sha256) "
                    self.db.query(query, vars={"name": name, "md5": md5_hash, "sha1": sha1_hash, "sha256": sha256_hash,
                                               "size": size})

                    # get sample id
                    res = self.search_sample_by_hash(sha256_hash)
                    sample_id = res[0].id

                    # insert report with sample_id
                    report_id = self.db.insert('reports', infected=infected, start_date=time.asctime(), end_date=None,
                                               sample_id=sample_id)

                    return report_id
        except Exception as e:
            print("Error Summary:", str(e))
            print("Error:", sys.exc_info()[1], md5_hash, sha1_hash, sha256_hash)
            return -1

    def add_scan_result(self, report_id, result, queued, scanning):
        # result e.g. {u'engine': u'0.100.2', u'updated': u'20190219', u'name': u'ClamAVMalice', u'has_internet':
        # False, u'infected': False, u'result': u'', u'speed': u'ULTRA', u'plugin_type': u'AV'}
        try:
            with self.reports_lock.writer_lock:
                with self.db.transaction():
                    scanners = self.get_scanner(result["name"]).list()

                    if len(scanners) == 0:
                        scanner_id = self.insert_scanner(
                            name=result["name"],
                            plugin_type=int(result["plugin_type"]),
                            has_internet=result["has_internet"],
                            speed=int(result["speed"]),
                            signature_version=result["updated"],
                            engine_version=result["engine"])
                    else:
                        scanner_id = scanners[0]["id"]

                    # skip insert if already exists
                    where = 'report_id = $report_id AND scanner_id = $scanner_id'
                    if len(list(self.db.select('results', where=where,
                                               vars={'report_id': report_id, 'scanner_id': scanner_id}))) != 0:
                        return

                    self.db.insert('results', report_id=report_id, scanner_id=scanner_id, queued=queued,
                                   scanning=scanning, result=json.dumps(result, cls=EnumEncoder))
        except Exception as err:
            print(err)

    def update_scan_result(self, report_id, result, queued, scanning):
        try:
            with self.reports_lock.writer_lock:
                with self.db.transaction():
                    scanners = self.get_scanner(result["name"]).list()

                    if len(scanners) == 0:
                        scanner_id = self.insert_scanner(
                            name=result["name"],
                            plugin_type=int(result["plugin_type"]),
                            has_internet=result["has_internet"],
                            speed=int(result["speed"]),
                            signature_version=result["updated"],
                            engine_version=result["engine"])
                    else:
                        scanner_id = scanners[0]["id"]

                    where = 'report_id = $report_id AND scanner_id = $scanner_id'
                    res = self.db.update('results', where=where,
                                         vars={'report_id': report_id, 'scanner_id': scanner_id}, queued=queued,
                                         scanning=scanning, result=json.dumps(result, cls=EnumEncoder))

                    if res == 0:
                        # no row updated, probably update called prior to add => it's a race
                        self.add_scan_result(report_id, result, queued, scanning)

        except Exception as e1:
            print("webapi: update_scan_result exception! report_id: {0} result: {1}".format(report_id, result))
            print(e1)

    def search_results_by_report_id(self, report_id):
        with self.reports_lock.reader_lock:
            with self.db.transaction():
                where = 'report_id = $report_id'
                rows = self.db.select("results", where=where, vars={'report_id': report_id}).list()

        results = []
        for row in rows:
            result = json.loads(row["result"])
            result["queued"] = row["queued"]
            result["scanning"] = row["scanning"]
            results.append(result)

        return results

    def search_report_by_id(self, report_id):
        with self.reports_lock.reader_lock:
            with self.db.transaction():
                query = "SELECT reports.id,samples.name,samples.md5,samples.sha1,samples.sha256,samples.size," \
                        "reports.infected,reports.start_date,reports.end_date " \
                        "FROM samples " \
                        "LEFT JOIN reports ON samples.id = reports.sample_id " \
                        "WHERE reports.id = $report_id"
                rows = self.db.query(query, vars={"report_id": report_id}).list()
                for row in rows:
                    row["result"] = self.search_results_by_report_id(report_id)
                return rows

    def search_sample_by_hash(self, file_hash):
        with self.reports_lock.reader_lock:
            with self.db.transaction():
                query = "SELECT samples.id,samples.name,samples.md5,samples.sha1,samples.sha256,samples.size," \
                        "reports.id AS report_id,reports.infected,reports.start_date,reports.end_date,results.result " \
                        "FROM samples " \
                        "LEFT JOIN reports ON samples.id = reports.sample_id " \
                        "LEFT JOIN results ON results.report_id = reports.id " \
                        "WHERE md5=$hash OR sha1=$hash OR sha256=$hash OR samples.name like $hash"
                rows = self.db.query(query, vars={"hash": file_hash})
                return rows

    def search_samples(self, value):
        with self.reports_lock.reader_lock:
            with self.db.transaction():
                if value is None:
                    query = "SELECT samples.id,samples.name,samples.md5,samples.sha1,samples.sha256,samples.size," \
                            "reports.id AS report_id,reports.infected,reports.start_date,reports.end_date " \
                            "FROM samples " \
                            "LEFT JOIN reports ON samples.id = reports.sample_id "
                    rows = self.db.query(query).list()
                else:
                    query = "SELECT samples.id,samples.name,samples.md5,samples.sha1,samples.sha256,samples.size," \
                            "reports.id AS report_id,reports.infected,reports.start_date,reports.end_date " \
                            "FROM samples " \
                            "LEFT JOIN reports ON samples.id = reports.sample_id " \
                            "WHERE md5=$val OR sha1=$val OR sha256=$val OR samples.name like $val"
                    rows = self.db.query(query, vars={"val": value}).list()

                for row in rows:
                    row["result"] = self.search_results_by_report_id(row["report_id"])
                return rows

    def count_reports(self):
        with self.reports_lock.reader_lock:
            with self.db.transaction():
                query = "SELECT COUNT(*) as total_reports FROM reports"
                return int(list(self.db.query(query))[0]["total_reports"])

    def last_samples(self, limit, page):
        with self.reports_lock.reader_lock:
            with self.db.transaction():
                offset = limit * page
                query = "SELECT samples.id,samples.name,samples.md5,samples.sha1,samples.sha256,samples.size," \
                        "reports.id AS report_id,reports.infected,reports.start_date,reports.end_date " \
                        "FROM samples " \
                        "LEFT JOIN reports ON samples.id = reports.sample_id " \
                        "ORDER BY reports.id desc " \
                        "LIMIT $limit " \
                        "OFFSET $offset"
                rows = self.db.query(query, vars={'limit': limit, 'offset': offset}).list()
                for row in rows:
                    row["result"] = self.search_results_by_report_id(row["report_id"])
                return rows

    def get_samples(self):
        with self.reports_lock.reader_lock:
            with self.db.transaction():
                query = "SELECT reports.id AS id,samples.name,samples.md5,samples.sha1," \
                        "samples.sha256,samples.size,reports.start_date,reports.end_date " \
                        "FROM samples " \
                        "LEFT JOIN reports ON samples.id = reports.sample_id "
                return self.db.query(query).list()

    def get_scanners(self):
        with self.db.transaction():
            rows = self.db.select("scanners")
            return rows

    def get_scanner(self, name):
        with self.db.transaction():
            where = 'name like $name'
            rows = self.db.select("scanners", where=where, vars={'name': name})
            return rows

    def insert_scanner(self, name, plugin_type, has_internet, speed, signature_version, engine_version):
        if isinstance(plugin_type, int):
            plugin_type_value = plugin_type
        else:
            plugin_type_value = plugin_type.value

        has_internet = 1 if has_internet is True else 0

        try:
            with self.db.transaction():
                row = self.get_scanner(name)
                if len(row.list()) == 0:
                    row = self.db.insert("scanners", name=name, plugin_type=plugin_type_value,
                                         has_internet=has_internet, speed=speed,
                                         signature_version=str(signature_version), engine_version=str(engine_version))

                return row
        except Exception as e:
            print("Exception insert_scanner")
            print(locals())
            print(e)
            return False

    def update_scanner(self, name, plugin_type, has_internet, speed, signature_version, engine_version=None):
        # prevent unknown type errors
        if isinstance(plugin_type, int):
            plugin_type_value = plugin_type
        else:
            plugin_type_value = plugin_type.value

        has_internet = 1 if has_internet is True else 0

        # store data
        where = 'name = $name'
        updated_rows = 0

        try:
            with self.db.transaction():
                if engine_version is not None:
                    updated_rows = self.db.update("scanners", vars={"name": name}, where=where,
                                                  plugin_type=plugin_type_value, has_internet=has_internet, speed=speed,
                                                  signature_version=str(signature_version),
                                                  engine_version=str(engine_version))
                else:
                    updated_rows = self.db.update("scanners", vars={"name": name}, where=where,
                                                  plugin_type=plugin_type_value, has_internet=has_internet,
                                                  speed=speed, signature_version=str(signature_version))
        except Exception as e:
            print("Exception update_scanner")
            print(locals())
            print(e)

        # insert new scanner if none existed)
        if updated_rows == 0:
            self.insert_scanner(
                name=name,
                plugin_type=plugin_type,
                has_internet=has_internet,
                speed=speed,
                signature_version=signature_version,
                engine_version=engine_version if engine_version is not None else "-")

        return updated_rows


# -----------------------------------------------------------------------
class last:
    def GET(self):
        try:
            i = web.input(limit=str(DEFAULT_PAGE_LIMIT), page="1")
            limit = min(max(int(i['limit']), 1), MAX_PAGE_LIMIT)
            page = max(int(i['page']) - 1, 0)

            with CDbSamples() as db:
                rows = db.last_samples(limit, page)
                total_reports_count = db.count_reports()

            result_array = convert_result_rows_to_ui_datastructure(rows)
            pagination = build_pagination(page, limit, total_reports_count)

            render = web.template.render(TEMPLATE_PATH, globals={
                "type": type,
                "map": map,
                "sorted": sorted,
                "result_has_error": result_has_error,
                "PLUGIN_TYPE": PLUGIN_TYPE})
            return render.last(result_array, pagination)
        except Exception as exc:
            traceback.print_exc()
            render = web.template.render(TEMPLATE_PATH)
            return render.error("Could not load the last reports: {0}".format(exc))


# -----------------------------------------------------------------------
class search:
    def GET(self):
        # support search using GET parameters
        i = web.input(q="", id="")
        if i["q"] != "" or i["id"] != "":
            return self.POST()

        # show search mask
        render = web.template.render(TEMPLATE_PATH)
        return render.search(None)

    def POST(self):
        render = web.template.render(TEMPLATE_PATH, globals={
            "type": type,
            "map": map,
            "sorted": sorted,
            "result_has_error": result_has_error,
            "plugin_type_to_string": plugin_type_to_string,
            "PLUGIN_TYPE": PLUGIN_TYPE})

        # Get querys from params
        querylist = []
        search = None

        with CDbSamples() as db:
            i = web.input(q="", id="")
            if i["q"] != "":
                querylist = i["q"].split(',')
                search = db.search_samples
            elif i["id"] != "":
                querylist = i["id"].split(',')
                search = db.search_report_by_id
            else:
                return render.search(None)

        # perform search
        result_array = []

        for query in list(set(querylist)):
            rows = search(query)
            result_array += convert_result_rows_to_ui_datastructure(rows)

        if len(result_array) == 0:
            return render.search("No match")

        return render.search_results(result_array, ','.join(querylist))


# -----------------------------------------------------------------------
class export_csv:
    def process_query_result(self, rows, headers):
        data = []
        for row in rows:
            data_row = {}
            result = row['result']

            for value in result:
                if "name" not in value:
                    continue

                name = value["name"]
                if int(value["plugin_type"]) == PLUGIN_TYPE.AV.value:
                    version = value['engine'].replace('\n', ' ').replace('\r', '') + \
                              ' ' + \
                              value['updated'].replace('\n', ' ').replace('\r', '')

                    has_error, error = result_has_error(value)

                    if has_error:
                        res = error
                    elif value["queued"] == 1:
                        res = "queued"
                    elif value["scanning"] == 1:
                        res = "scanning"
                    else:
                        # no error, not scanning or queued => should be done :)
                        if "results" in value:
                            # fsecure returning results of 2 engines. entry's called resultS with s instead of result
                            res = " ".join(value['results'].values())
                        else:
                            res = value['result'] if len(value['result']) != 0 else 'clean'

                    data_row[name] = res
                    data_row[name + '-version'] = version
                else:
                    data_row[name] = json.dumps(value, cls=EnumEncoder)

            for key in headers:
                data_row[key] = row[key]

            data.append(data_row)
        return data

    def GET(self):
        headers = ['name', 'md5', 'sha1', 'sha256', 'start_date']
        data = []

        with CDbSamples() as db:
            # get querys
            i = web.input(q=None, l=None, p=None)
            if i["q"] is not None:
                print("all results with query")
                querys = list(set(i["q"].split(',')))

                # execute search
                for query in querys:
                    rows = db.search_samples(query)
                    data += self.process_query_result(rows, headers)

            elif i["l"] is not None and i["p"] is not None:
                print("limited search")
                limit = min(max(int(i["l"]), 1), MAX_PAGE_LIMIT)
                page = max(int(i["p"]) - 1, 0)  # the UI uses 1 based page numbers
                rows = db.last_samples(limit, page)
                data += self.process_query_result(rows, headers)

            else:
                print("all results")
                rows = db.search_samples(None)
                data += self.process_query_result(rows, headers)

        # generate headers
        engines = set()
        for row in data:
            engines.update(row)
        engines = list(engines - set(headers))
        engines.sort()

        # return & generate csv
        csv = [';'.join(headers + engines)]
        for report in data:
            row = []
            for key in headers:
                row.append(report.get(key, 'n/a'))

            for key in engines:
                row.append(report.get(key, 'not scanned'))

            csv.append(';'.join(csv_cell(value) for value in row))

        web.header('Content-Type', 'text/csv')
        web.header('Content-disposition', 'attachment; filename=multi-av-export.csv')

        return '\n'.join(csv)


# -----------------------------------------------------------------------
class index:
    def GET(self):
        with CDbSamples() as db:
            db_scanners = db.get_scanners().list()

        for scanner in db_scanners:
            scanner["enabled"] = ENABLED_SCANNERS.get(scanner.name, False)
            scanner["speed"] = AV_SPEED(int(scanner["speed"])).name.lower().capitalize()
            scanner["plugin_type"] = PLUGIN_TYPE(int(scanner["plugin_type"])).name.lower().capitalize()

        render = web.template.render(TEMPLATE_PATH, globals={"sorted": sorted})
        return render.index(db_scanners, cpu_count(), AV_SPEED)


# -----------------------------------------------------------------------
class about:
    def GET(self):
        render = web.template.render(TEMPLATE_PATH)
        return render.about()


# -----------------------------------------------------------------------
class api_manage_sample:
    def GET(self, sample_id):
        try:
            sample_id = int(sample_id)
            if sample_id <= 0:
                raise Exception("invalid sample id")

            with CDbSamples() as db:
                result = db.search_report_by_id(sample_id)

            if len(result) != 1:
                print("webapi: error returning report for id {0}: not found".format(sample_id))
                raise Exception("report not found")

            print("webapi: returning report for id {0}".format(sample_id))

            web.header("Content-Type", "application/json")
            return json.dumps(result[0], cls=EnumEncoder)
        except Exception as e:
            raise web.HTTPError(status="400 Bad Request", headers={"Content-Type": "application/json"},
                                data=json.dumps({
                                    "error": str(e)
                                }))


# -----------------------------------------------------------------------
class api_sample:
    def GET(self):
        try:
            with CDbSamples() as db:
                samples = db.get_samples()

            web.header("Content-Type", "application/json")
            return json.dumps(samples)
        except Exception as e:
            raise web.HTTPError(status="400 Bad Request", headers={"Content-Type": "application/json"},
                                data=json.dumps({
                                    "error": str(e)
                                }))

    def POST(self):
        try:
            request_data = json.loads(web.data())
            if not isinstance(request_data, dict):
                raise ValueError("request body must be a json object")

            for parameter in ("minspeed", "allow_internet", "sample", "sample_name"):
                if parameter not in request_data:
                    raise ValueError("missing parameter: {0}".format(parameter))

            av_min_speed = AV_SPEED(int(request_data["minspeed"]))
            av_allow_internet = parse_bool(request_data["allow_internet"])

            try:
                buf = base64.b64decode(request_data["sample"], validate=True)
            except (binascii.Error, ValueError) as err:
                raise ValueError("sample is not valid base64") from err

            filename = os.path.basename(str(request_data["sample_name"])) or "sample"
            report = queue_sample_scan(filename, buf, av_min_speed, av_allow_internet)

            web.header("Content-Type", "application/json")
            return json.dumps(report, cls=EnumEncoder)
        except Exception as e:
            raise web.HTTPError(status="400 Bad Request", headers={"Content-Type": "application/json"},
                                data=json.dumps({
                                    "error": str(e)
                                }))

    # Function to call after a scan task is processed
    def post_engine_scan_action(self, report_id, res):
        try:
            res = json.loads(res)
            scanner_name = res["name"]

            print("webapi: updateing result from scanner {0}".format(scanner_name))
            with CDbSamples() as db:
                db.update_scan_result(report_id, res, queued=False, scanning=False)
                print("webapi: updated result from {0}".format(scanner_name))

                # Update scanner db
                if "error" in res:
                    return

                signature_version = res["updated"] if "updated" in res else "-"
                engine_version = res["engine"] if "engine" in res else "-"
                plugin_type = res["plugin_type"]
                has_internet = res["has_internet"]
                speed = res["speed"]

                print("webapi: updating scanner data for {0}".format(scanner_name))
                db.update_scanner(
                    name=scanner_name,
                    plugin_type=plugin_type,
                    has_internet=has_internet,
                    speed=speed,
                    signature_version=signature_version,
                    engine_version=engine_version)
                print("webapi: scanner db update for {0} complete".format(scanner_name))

        except Exception as e:
            print("webapi: post engine scan exception")
            print(e)

    def post_scan_action(self, report_id, res):
        print("webapi: finishing scan report {0}".format(report_id))
        try:
            with CDbSamples() as db:
                db.finish_sample_report(report_id)

            print("webapi: Scan report for {0} finished".format(report_id))
        except Exception as e:
            print("webapi: post scan action exception")
            print(e)

    def pre_scan_action(self, report_id, engine, filename):
        print("webapi: scanning file of report {0} with engine {1}...!".format(report_id, engine.name))
        try:
            with CDbSamples() as db:
                db.update_scan_result(report_id, {
                    'scanning': True,
                    'engine': '',
                    'updated': '',
                    'name': engine.name,
                    'has_internet': engine.container_requires_internet,
                    'infected': '',
                    'result': '',
                    'speed': engine.speed.value,
                    'plugin_type': engine.plugin_type.value
                }, queued=False, scanning=True)

            print("webapi: state of engine {1} in report {0} is set to scanning".format(report_id, engine.name))
        except Exception as e:
            print("webapi: pre scan action exception")
            print(e)


# -----------------------------------------------------------------------
def queue_sample_scan(filename, buf, av_min_speed=AV_SPEED.ALL, av_allow_internet=False):
    """Persist a sample, queue it for scanning and return the initial report."""
    report = {
        "hashes": {
            "md5": md5(buf).hexdigest(),
            "sha1": sha1(buf).hexdigest(),
            "sha256": sha256(buf).hexdigest()
        },
        "file": {
            "name": filename,
            "size": len(buf),
        }
    }

    handler = api_sample()
    with CDbSamples() as db:
        report["id"] = db.create_sample_report(filename, buf)
        if report["id"] == -1:
            raise Exception("could not store the sample in the database")

        scan_promise = CAV.scan_buffer(
            buf,
            av_min_speed,
            av_allow_internet,
            {"pre": [lambda engine, filename: handler.pre_scan_action(report["id"], engine, filename)]})

        scan_promise.engine_then(
            lambda res: handler.post_engine_scan_action(report["id"], res),
            lambda res: handler.post_engine_scan_action(report["id"], res)
        )
        scan_promise.then(
            lambda res: handler.post_scan_action(report["id"], res),
            lambda res: handler.post_scan_action(report["id"], res)
        )

        # Create initial scan reports in db
        for engine in scan_promise.get_scanning_engines():
            initial_scan_report = {
                'engine': '',
                'updated': '',
                'name': engine.name,
                'has_internet': engine.container_requires_internet,
                'infected': '',
                'result': '',
                'speed': engine.speed.value,
                'plugin_type': engine.plugin_type.value
            }
            db.add_scan_result(report["id"], initial_scan_report, queued=True, scanning=False)

    print("webapi: scan of report {0} queued".format(report["id"]))
    return report


# -----------------------------------------------------------------------
class api_scanner:
    def GET(self):
        try:
            with CDbSamples() as db:
                rows = db.get_scanners().list()

            scanners = []
            for row in rows:
                scanners.append({
                    "name": row["name"],
                    "enabled": ENABLED_SCANNERS.get(row["name"], False),
                    "plugin_type": PLUGIN_TYPE(int(row["plugin_type"])).name,
                    "speed": AV_SPEED(int(row["speed"])).name,
                    "has_internet": bool(row["has_internet"]),
                    "signature_version": row["signature_version"],
                    "engine_version": row["engine_version"],
                })

            web.header("Content-Type", "application/json")
            return json.dumps(scanners)
        except Exception as e:
            raise web.HTTPError(status="500 Internal Server Error", headers={"Content-Type": "application/json"},
                                data=json.dumps({"error": str(e)}))


# -----------------------------------------------------------------------
# Non js upload via web form (dropzone fallback)
class upload:
    def POST(self):
        render = web.template.render(TEMPLATE_PATH)

        i = web.input(file_upload={})
        file_upload = i["file_upload"]
        filename = getattr(file_upload, "filename", None)
        if not filename:
            return render.error("No file uploaded or invalid file.")

        buf = read_uploaded_file(file_upload)
        report = queue_sample_scan(os.path.basename(filename), buf)

        raise web.seeother("/search?id={0}".format(report["id"]))


def read_uploaded_file(file_upload):
    raw = getattr(file_upload, "raw", None)
    if isinstance(raw, bytes):
        return raw
    value = getattr(file_upload, "value", None)
    if isinstance(value, bytes):
        return value
    return file_upload.file.read()


# -----------------------------------------------------------------------
update_results = {
    "start_date": "-",
    "end_date": "-",
    "is_auto_scale_strategy": False,
    "last_refresh": None,
    "update_scan_lock": None,
    "results": dict()
}


class update:
    def GET(self):
        if update_results["start_date"] == "-" and update_results["end_date"] == "-":
            return index().GET()

        # show results
        render = web.template.render(TEMPLATE_PATH,
                                     globals={"sorted": sorted, "plugin_type_to_string": plugin_type_to_string})
        update_results['last_refresh'] = datetime.datetime.now()
        return render.update(update_results)

    def _post_engine_update(self, result):
        try:
            scanner_name = result['engine']
            print("webapi: update of {0} complete!".format(scanner_name))

            # store to temp object
            if update_results['is_auto_scale_strategy']:
                result["exported"] = "..."

            update_results['results'][result['container_name']] = result

            # update db if required
            update_success = not str(result['updated']).startswith("error")
            if update_success:
                plugin_type = result["plugin_type"]
                has_internet = result["has_internet"]
                signature_version = result["signature_version"]
                engine_version = result.get("container_version", "-")
                speed = int(result["speed"].value)

                with CDbSamples() as db:
                    db.update_scanner(
                        name=scanner_name,
                        plugin_type=plugin_type,
                        has_internet=has_internet,
                        speed=speed,
                        signature_version=signature_version,
                        engine_version=engine_version)

        except Exception as exc:
            print("webapi: _post_engine_update EXCEPTION", exc)
            traceback.print_exc()

    def _post_all_engines_updated(self, result):
        try:
            update_results['engine_update_complete_date'] = datetime.datetime.now()
            print("webapi: all engines updated")
        except Exception as exc:
            print("webapi: _post_all_engines_updated EXCEPTION", exc)
            traceback.print_exc()

    def _post_engine_export(self, result):
        try:
            '''result = {
          "machine_id": self.id,
          "engine_names": [engine_name, ...],
          "images": images,
          "date": datetime.datetime.now()}'''
            if isinstance(result, Exception):
                print("webapi: exception in _post_engine_export result detected")
                print(result)
                return

            print("webapi: export process finished: machine_id: {0} engine: {1}".format(result['machine_id'], " ".join(
                result['engine_names'])))
            for engine_name in result["engine_names"]:
                # set exported as ok
                update_results['results'][engine_name]["exported"] = "ok"
                # set scp as ongoing
                for machine_id in list(update_results['machine_results']):
                    update_results['machine_results'][machine_id][engine_name] = "scp"
        except Exception as exc:
            print("webapi: _post_engine_export EXCEPTION", exc)
            traceback.print_exc()

    def _post_all_engine_exported(self, result):
        try:
            update_results['engine_export_complete_date'] = datetime.datetime.now()
            print("webapi: all engines exported")
        except Exception as exc:
            print("webapi: _post_all_engine_exported EXCEPTION", exc)
            traceback.print_exc()

    def _post_scp_to_workers(self, result):
        try:
            '''result = {
          "machine_id": manager_machine.id,
          "file": update_file,
          "engine_name": engine_name,
          "date": datetime.datetime.now()}'''
            if isinstance(result, Exception):
                print("webapi: exception in scp_process result detected")
                print(result)
                return

            engine_name = result['engine_name']
            print("webapi: scp process finished: machine_id: {0} engine: {1}".format(result['machine'].id, engine_name))

            for machine_id in list(update_results['machine_results']):
                if update_results["update_scan_lock"]:
                    update_results['machine_results'][machine_id][engine_name] = "load"
                else:
                    update_results['machine_results'][machine_id][engine_name] = "wait"

            # check if all promises are resolved
            all_resolved = True
            for machine_id in list(update_results['machine_results']):
                for engine_name in list(update_results['machine_results'][machine_id]):
                    if update_results['machine_results'][machine_id][engine_name] == "-":
                        all_resolved = False

            if all_resolved:
                print("webapi: all scp promises fullfiled. setting scp_complete_date...")
                update_results['scp_complete_date'] = datetime.datetime.now()

        except Exception as exc:
            print("webapi: _post_scp_to_workers EXCEPTION", exc)
            print(result)
            traceback.print_exc()

    def _worker_image_load_unlocked(self, result):
        try:
            for machine_id in list(update_results['machine_results']):
                for engine_name in list(update_results['machine_results'][machine_id]):
                    if update_results['machine_results'][machine_id][engine_name] == "wait":
                        update_results['machine_results'][machine_id][engine_name] = "load"

            update_results['update_scan_lock'] = "set"
            update_results['load_started_date'] = result
        except Exception as exc:
            print("webapi: _worker_image_load_started EXCEPTION", exc)
            traceback.print_exc()

    def _post_worker_image_load(self, result):
        try:
            ''' result = {
            "machine_id": machine_id,
            "engine_name": engine_name,
            "update_file": update_file,
            "date": str(datetime.datetime.now())}'''
            if isinstance(result, Exception):
                print("webapi: exception in _post_worker_image_load result detected")
                print(result)
                return

            print("webapi: image load finished: machine_id: {0} engine: {1}".format(result['machine_id'],
                                                                                    result['engine_name']))
            update_results['machine_results'][result['machine_id']][result['engine_name']] = "ok"
            # no need to check if all promises are resolved => if so, update promise if resolved
        except Exception as exc:
            print("webapi: _post_worker_image_load EXCEPTION", exc)
            traceback.print_exc()

    def _update_complete(self, result):
        try:
            update_results['end_date'] = datetime.datetime.now()
            update_results["update_scan_lock"] = "unset"
            print("webapi: update complete")
        except Exception as exc:
            print("webapi: _update_complete EXCEPTION", exc)
            traceback.print_exc()

    def _initialize_update_data_structure(self):
        update_results.clear()
        update_results.update({
            "start_date": "-",
            "end_date": "-",
            "is_auto_scale_strategy": False,
            "last_refresh": None,
            "update_scan_lock": None,
            "results": dict()
        })

    def POST(self):
        # check if update is already running / pending
        if update_results["start_date"] != "-" and update_results["end_date"] == "-":
            return self.GET()

        # Initialize data structure
        self._initialize_update_data_structure()

        # Update
        update_results['start_date'] = datetime.datetime.now()
        update_results['is_auto_scale_strategy'] = isinstance(CAV.scanner_strategy, AutoScaleDockerStrategy)

        print("webapi: starting update of all containers...")
        update_promise = CAV.update()

        if update_results['is_auto_scale_strategy']:
            # AUTO SCALE STRATEGY UPDATE
            update_results['engine_update_complete_date'] = "-"
            update_results['engine_export_complete_date'] = "-"
            update_results['scp_complete_date'] = "-"
            update_results['load_started_date'] = "-"
            update_results['update_scan_lock'] = "queue"
            update_results['machine_results'] = dict()

            # update temp data structure with results
            update_promise["engine_update_promise"].engine_then(
                lambda res: self._post_engine_update(res),
                lambda res: self._post_engine_update(res)
            ).then(
                lambda res: self._post_all_engines_updated(res),
                lambda res: self._post_all_engines_updated(res)
            )

            # export promises
            update_promise["engine_export_promise"].engine_then(
                lambda res: self._post_engine_export(res),
                lambda res: self._post_engine_export(res)
            ).then(
                lambda res: self._post_all_engine_exported(res),
                lambda res: self._post_all_engine_exported(res)
            )

            # scp promises
            for worker, multi_action_promise in update_promise["scp_to_workers_promises"].items():
                multi_action_promise.engine_then(
                    lambda res: self._post_scp_to_workers(res),
                    lambda res: self._post_scp_to_workers(res)
                )
            # load unlocked promise (hits when lock tasks is executed by the pool)
            update_promise["worker_image_load_unlocked_promise"].then(
                lambda res: self._worker_image_load_unlocked(res),
                None
            )

            # load promises
            for worker, multi_action_promise in update_promise["worker_images_load_promises"].items():
                multi_action_promise.engine_then(
                    lambda res: self._post_worker_image_load(res),
                    lambda res: self._post_worker_image_load(res)
                )

            update_promise['update_complete_promise'].then(
                lambda res: self._update_complete(res),
                lambda res: self._update_complete(res)
            )

            # set initial data in temp data structure
            for machine, engine_dict in update_promise["scp_to_workers_promises"].items():
                update_results['machine_results'][machine.id] = dict()
                for engine, values in engine_dict._engine_promises.items():
                    update_results['machine_results'][machine.id][engine.container_name] = "-"

            for engine in update_promise["engine_update_promise"].get_scanning_engines():
                update_results["results"][engine.container_name] = {
                    'engine': engine.name,
                    'updated': "...",
                    'exported': "-",
                    'old_signature_version': "...",
                    'old_container_build_time': "...",
                    'signature_version': "...",
                    'container_build_time': "...",
                    'plugin_type': engine.plugin_type,
                    'has_internet': engine.container_requires_internet,
                    'speed': engine.speed
                }
        elif isinstance(CAV.scanner_strategy, LocalNoLimitDockerStrategy):
            update_results["update_scan_lock"] = "set"

            # update temp data structure with results
            update_promise.engine_then(
                lambda res: self._post_engine_update(res),
                lambda res: self._post_engine_update(res)
            ).then(
                lambda res: self._update_complete(res),
                lambda res: self._update_complete(res)
            )

            for engine in update_promise.get_scanning_engines():
                update_results["results"][engine.container_name] = {
                    'engine': engine.name,
                    'updated': "...",
                    'exported': "-",
                    'old_signature_version': "...",
                    'old_container_build_time': "...",
                    'signature_version': "...",
                    'container_build_time': "...",
                    'plugin_type': engine.plugin_type,
                    'has_internet': engine.container_requires_internet,
                    'speed': engine.speed
                }
        elif isinstance(CAV.scanner_strategy, LocalLimitDockerStrategy):
            # update temp data structure with results
            update_promise["engine_update_promise"].engine_then(
                lambda res: self._post_engine_update(res),
                lambda res: self._post_engine_update(res)
            ).then(
                lambda res: self._update_complete(res),
                lambda res: self._update_complete(res)
            )

            # load unlocked promise (hits when lock tasks is executed by the pool)
            def update_lock_state(state):
                update_results['update_scan_lock'] = state

            update_promise["update_lock_set_promise"].then(
                lambda res: update_lock_state("set"), None
            )

            update_results['update_scan_lock'] = "queue"
            for engine in update_promise["engine_update_promise"].get_scanning_engines():
                update_results["results"][engine.container_name] = {
                    'engine': engine.name,
                    'updated': "...",
                    'exported': "-",
                    'old_signature_version': "...",
                    'old_container_build_time': "...",
                    'signature_version': "...",
                    'container_build_time': "...",
                    'plugin_type': engine.plugin_type,
                    'has_internet': engine.container_requires_internet,
                    'speed': engine.speed
                }

        return self.GET()


# -----------------------------------------------------------------------
class system:
    def GET(self):
        statistics = scan_strategy.get_statistics()

        statistics["cpu_count"] = cpu_count()

        render = web.template.render(TEMPLATE_PATH, globals={"type": type})
        return render.system(statistics)
