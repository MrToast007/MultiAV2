# -*- coding: utf-8 -*-


# MultiAV scanner wrapper version 0.0.1
# Copyright (c) 2014, Joxean Koret
#
# License:
#
# MultiAV is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser Public License as published by the
# Free Software Foundation, either version 3 of the License, or (at your
# option) any later version.
#
# MultiAV is distributed in the hope that it will be  useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Lesser Public License for more details.
#
# You should have received a copy of the GNU Lesser Public License
# along with DoctestAll.  If not, see
# <http://www.gnu.org/licenses/>.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>
#
# Description:
#
# This script runs AV engines and file analysis tools, each in its own docker
# image built from multiav/plugins (see ENGINE_CLASSES below). Free engines:
# ClamAV, YARA, FileInfo, PEScan, FLOSS and Windows Defender (loadlibrary);
# hash lookups: Shadowserver, VirusTotal and NSRL; licensed engines that need
# vendor files: Avast, Dr.Web, McAfee/Trellix, Kaspersky, IKARUS and eScan.
#
# Features:
#
#   * Parallel scan, by default, based on the number of CPUs.
#   * Analysis by AV engine speed.
#

import glob
import json
import os
import re
import shlex

from enum import Enum
from hashlib import sha1
from tempfile import NamedTemporaryFile

from multiav.multiactionpromise import MultiActionPromise
from multiav.scannerstrategy import ScannerStrategy

MALWARE_DIR = "/tmp/malware"
SCANNER_COMMAND = "/usr/local/bin/avscan"
NSRL_DATABASE_MOUNT = "/opt/nsrl/rds.db"
ICAP_SECTION_PREFIX = "ICAP:"
SAMPLE_FILE_MODE = 0o664
MIN_JSON_RESPONSE_LENGTH = len('{"0":0}')
HASH_LOOKUP_MAX_ATTEMPTS = 3


class OrderedEnum(Enum):
    def __ge__(self, other):
        if self.__class__ is other.__class__:
            return self.value >= other.value
        return NotImplemented

    def __gt__(self, other):
        if self.__class__ is other.__class__:
            return self.value > other.value
        return NotImplemented

    def __le__(self, other):
        if self.__class__ is other.__class__:
            return self.value <= other.value
        return NotImplemented

    def __lt__(self, other):
        if self.__class__ is other.__class__:
            return self.value < other.value
        return NotImplemented


class AV_SPEED(OrderedEnum):
    ALL = 3  # Run only when all engines must be executed
    ULTRA = -1
    FAST = 0
    MEDIUM = 1
    SLOW = 2


class PLUGIN_TYPE(OrderedEnum):
    # LEGACY = 0
    AV = 1
    METADATA = 2
    INTEL = 3
    FILE_FORMATS = 4


class CDockerAvScanner():
    def __init__(self, cfg_parser, name):
        self.cfg_parser = cfg_parser
        self.name = name
        self.speed = AV_SPEED.SLOW
        self.plugin_type = None
        self.container_name = None
        self.scan_timeout = int(self.cfg_parser.gets("MULTIAV", "SCAN_TIMEOUT", 120))
        self.container = None
        self.container_requires_internet = int(self.cfg_parser.gets(self.name, "ENABLE_INTERNET_ACCESS", 0)) == 1
        self.container_build_url_override = self.cfg_parser.gets(self.name, "DOCKER_BUILD_URL_OVERRIDE", None)
        self.container_run_command_arguments = dict()
        self.container_run_docker_parameters = dict()
        # passed to the container as --env NAME=VALUE (quoted), e.g. API keys
        self.container_environment = dict()
        # folder under multiav/plugins holding the Dockerfile; defaults to container_name
        self.plugin_folder = None
        self.container_build_params = dict()
        self.update_pull_supported = True
        self.update_command_supported = True
        # every image built from multiav/plugins exposes the same command
        self.binary_path = SCANNER_COMMAND
        self.container_additional_files = []

    def is_disabled(self):
        try:
            val = self.cfg_parser.get(self.name, "DISABLED")

            if val == "0" or val.lower() == "false":
                return False

            return True
        except Exception as exc:
            print(exc)
            return False

    def scan(self, path):
        try:
            # build request params
            filename = os.path.basename(path)

            if self.container.machine.max_scans_per_container == 1:
                # run and scan command only, container is removed post scan by docker
                run_cmd = self.container.get_run_and_scan_command(filename)
                response = self.container.machine.execute_command(run_cmd)
            else:
                response = self._scan_in_running_container(path, filename)

            response_obj = json.loads(extract_json_object(response))
            return self._normalize_results(response_obj)
        except Exception as e:
            container_id = self.container.id if self.container is not None else "-"
            print("[{0}] Container: {2} Exception in scan method: {1}".format(self.name, e, container_id))
            return self._error_result(e)

    def _scan_in_running_container(self, path, filename):
        # copy sample into the long running container, scan it and clean up again
        machine = self.container.machine
        container_path = "/malware/{0}".format(filename)
        machine.execute_command("docker cp {0} {1}:{2}".format(path, self.container.id, container_path))
        try:
            scan_cmd = "docker exec {0} {1} --timeout {2} {3}".format(
                self.container.id, self.binary_path, self.scan_timeout, filename)
            return machine.execute_command(scan_cmd)
        finally:
            machine.execute_command("docker exec {0} rm -f {1}".format(self.container.id, container_path))

    def _error_result(self, error):
        return {
            "error": "{0}".format(error),
            "infected": False,
            "engine": "-",
            "updated": "-",
            "has_internet": self.container_requires_internet,
            "speed": self.speed.name
        }

    def _normalize_results(self, response_obj):
        result = {}

        # normalize
        if self.plugin_type == PLUGIN_TYPE.AV:
            result = response_obj[list(response_obj)[0]]
        elif self.plugin_type == PLUGIN_TYPE.METADATA or self.plugin_type == PLUGIN_TYPE.FILE_FORMATS:
            result = response_obj
        elif self.plugin_type == PLUGIN_TYPE.INTEL:
            if len(response_obj) == 1:
                result = response_obj[list(response_obj)[0]]
            else:
                result = response_obj

        # remove empty errors
        if "error" in result and result["error"] == "":
            del result["error"]

        return result


class CDockerHashLookupService(CDockerAvScanner):
    def __init__(self, cfg_parser, name):
        CDockerAvScanner.__init__(self, cfg_parser, name)

    def scan(self, path):
        try:
            with open(path, "rb") as binary_file:
                # Read the whole file at once
                buf = binary_file.read()

            # calculate hash
            filehash = sha1(buf).hexdigest()

            # scan, retrying a few times as lookup services sometimes return empty responses
            cmd = self.container.get_run_and_scan_command("lookup {0}".format(filehash))

            response = ""
            for _attempt in range(HASH_LOOKUP_MAX_ATTEMPTS):
                response = self.container.machine.execute_command(cmd)
                if len(response.strip()) >= MIN_JSON_RESPONSE_LENGTH:
                    break
                print("[{0}] Scan response empty. trying again...".format(self.name))

            response_obj = json.loads(extract_json_object(response))
            return self._normalize_results(response_obj)

        except Exception as e:
            container_id = self.container.id if self.container is not None else "-"
            print("[{0}] Container: {2} Exception in scan method: {1}".format(self.name, e, container_id))
            return self._error_result(e)


class CFileInfo(CDockerAvScanner):
    def __init__(self, cfg_parser):
        CDockerAvScanner.__init__(self, cfg_parser, "FileInfo")
        self.speed = AV_SPEED.ULTRA
        self.plugin_type = PLUGIN_TYPE.METADATA
        self.container_name = "fileinfo"


class CPEScanMalicePlugin(CDockerAvScanner):
    def __init__(self, cfg_parser):
        CDockerAvScanner.__init__(self, cfg_parser, "PEScan")
        self.speed = AV_SPEED.FAST
        self.plugin_type = PLUGIN_TYPE.FILE_FORMATS
        self.container_name = "pescan"
        self.update_command_supported = False


class CFlossMalicePlugin(CDockerAvScanner):
    def __init__(self, cfg_parser):
        CDockerAvScanner.__init__(self, cfg_parser, "Floss")
        self.speed = AV_SPEED.SLOW
        self.plugin_type = PLUGIN_TYPE.FILE_FORMATS
        self.container_name = "floss"
        self.update_command_supported = False


class CWindowsDefenderMalicePlugin(CDockerAvScanner):
    def __init__(self, cfg_parser):
        CDockerAvScanner.__init__(self, cfg_parser, "WindowsDefender")
        self.speed = AV_SPEED.FAST
        self.plugin_type = PLUGIN_TYPE.AV
        self.container_name = "windows-defender"
        self.container_run_docker_parameters["--security-opt"] = "seccomp=seccomp.json"
        self.container_additional_files.append("seccomp.json")


class CAvastMalicePlugin(CDockerAvScanner):
    def __init__(self, cfg_parser):
        CDockerAvScanner.__init__(self, cfg_parser, "Avast")
        self.speed = AV_SPEED.FAST
        self.plugin_type = PLUGIN_TYPE.AV
        self.container_name = "avast"


class CClamAVMalicePlugin(CDockerAvScanner):
    def __init__(self, cfg_parser):
        CDockerAvScanner.__init__(self, cfg_parser, "ClamAV")
        self.speed = AV_SPEED.ULTRA
        self.plugin_type = PLUGIN_TYPE.AV
        self.container_name = "clamav"


class CDrWebMalicePlugin(CDockerAvScanner):
    def __init__(self, cfg_parser):
        CDockerAvScanner.__init__(self, cfg_parser, "DrWeb")
        self.speed = AV_SPEED.SLOW
        self.plugin_type = PLUGIN_TYPE.AV
        self.container_name = "drweb"


class CEScanMalicePlugin(CDockerAvScanner):
    def __init__(self, cfg_parser):
        CDockerAvScanner.__init__(self, cfg_parser, "EScan")
        self.speed = AV_SPEED.FAST
        self.plugin_type = PLUGIN_TYPE.AV
        self.container_name = "escan"


class CKasperskyMalicePlugin(CDockerAvScanner):
    def __init__(self, cfg_parser):
        CDockerAvScanner.__init__(self, cfg_parser, "Kaspersky")
        self.speed = AV_SPEED.FAST
        self.plugin_type = PLUGIN_TYPE.AV
        self.container_name = "kaspersky"


class CMcAfeeMalicePlugin(CDockerAvScanner):
    def __init__(self, cfg_parser):
        CDockerAvScanner.__init__(self, cfg_parser, "McAfee")
        self.speed = AV_SPEED.FAST
        self.plugin_type = PLUGIN_TYPE.AV
        self.container_name = "mcafee"


class CYaraMalicePlugin(CDockerAvScanner):
    def __init__(self, cfg_parser):
        CDockerAvScanner.__init__(self, cfg_parser, "Yara")
        self.speed = AV_SPEED.MEDIUM
        self.plugin_type = PLUGIN_TYPE.METADATA
        self.container_name = "yara"


class CShadowServerMalicePlugin(CDockerHashLookupService):
    def __init__(self, cfg_parser):
        CDockerHashLookupService.__init__(self, cfg_parser, "ShadowServer")
        self.speed = AV_SPEED.FAST
        self.plugin_type = PLUGIN_TYPE.INTEL
        self.container_name = "shadow-server"
        self.update_command_supported = False


class CVirusTotalMalicePlugin(CDockerHashLookupService):
    def __init__(self, cfg_parser):
        CDockerHashLookupService.__init__(self, cfg_parser, "VirusTotal")
        self.speed = AV_SPEED.FAST
        self.plugin_type = PLUGIN_TYPE.INTEL
        self.container_name = "virustotal"
        api_key = (cfg_parser.gets(self.name, "API_KEY", "") or "").strip()
        if api_key:
            self.container_environment["VT_API_KEY"] = api_key
        self.update_command_supported = False


class CNationalSoftwareReferenceLibraryMalicePlugin(CDockerHashLookupService):
    def __init__(self, cfg_parser):
        CDockerHashLookupService.__init__(self, cfg_parser, "NSRL")
        self.speed = AV_SPEED.FAST
        self.plugin_type = PLUGIN_TYPE.INTEL
        self.container_name = "nsrl"
        database_path = (cfg_parser.gets(self.name, "DATABASE_PATH", "") or "").strip()
        if database_path:
            mount = "{0}:{1}:ro".format(database_path, NSRL_DATABASE_MOUNT)
            self.container_run_docker_parameters["--volume"] = shlex.quote(mount)
        self.update_command_supported = False


class CIkarusMalicePlugin(CDockerAvScanner):
    def __init__(self, cfg_parser):
        CDockerAvScanner.__init__(self, cfg_parser, "Ikarus")
        self.speed = AV_SPEED.FAST
        self.plugin_type = PLUGIN_TYPE.AV
        self.container_name = "ikarus"
        self.container_run_docker_parameters["--shm-size"] = "256m"  # default is 64m. Bus error on scan if omitted


class CIcapScanner(CDockerAvScanner):
    """An antivirus server reached over ICAP, configured by an [ICAP:<Name>] section.

    One subclass per section is created by icap_engine_classes(); each gets its own
    image tag (multiav/icap-<name>) built from the shared multiav/plugins/icap folder.
    """
    SECTION = None

    def __init__(self, cfg_parser):
        CDockerAvScanner.__init__(self, cfg_parser, self.SECTION)
        label = self.SECTION[len(ICAP_SECTION_PREFIX):]
        self.speed = AV_SPEED.FAST
        self.plugin_type = PLUGIN_TYPE.AV
        self.container_name = "icap-{0}".format(icap_slug(label))
        self.plugin_folder = "icap"
        # the ICAP server is outside the container, so the container needs a routed network
        self.container_requires_internet = int(cfg_parser.gets(self.name, "ENABLE_INTERNET_ACCESS", 1)) == 1
        self.container_environment["ICAP_URL"] = (cfg_parser.gets(self.name, "URL", "") or "").strip()
        self.container_environment["ICAP_MODE"] = (cfg_parser.gets(self.name, "MODE", "respmod") or "").strip()
        self.container_environment["ICAP_NAME"] = label
        self.update_command_supported = False


def icap_slug(label):
    slug = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")
    if not slug:
        raise ValueError("[{0}{1}] needs a name made of letters or digits".format(ICAP_SECTION_PREFIX, label))
    return slug


def icap_engine_classes(cfg_parser):
    """One engine class per [ICAP:<Name>] section in the config."""
    classes = []
    for section in cfg_parser.sections():
        if section.startswith(ICAP_SECTION_PREFIX) and len(section) > len(ICAP_SECTION_PREFIX):
            class_name = "CIcap_{0}".format(icap_slug(section[len(ICAP_SECTION_PREFIX):]).replace("-", "_"))
            classes.append(type(class_name, (CIcapScanner,), {"SECTION": section}))
    return classes


ENGINE_CLASSES = (CFileInfo, CWindowsDefenderMalicePlugin, CAvastMalicePlugin,
                  CClamAVMalicePlugin, CDrWebMalicePlugin, CEScanMalicePlugin,
                  CKasperskyMalicePlugin, CMcAfeeMalicePlugin, CYaraMalicePlugin,
                  CShadowServerMalicePlugin, CVirusTotalMalicePlugin,
                  CNationalSoftwareReferenceLibraryMalicePlugin, CPEScanMalicePlugin,
                  CFlossMalicePlugin, CIkarusMalicePlugin)


class InvalidScannerStrategyException(Exception):
    pass


# -----------------------------------------------------------------------
class CMultiAV:
    def __init__(self, scanner_strategy, config_parser, auto_pull=False, auto_start=False):
        self.engines = list(ENGINE_CLASSES) + icap_engine_classes(config_parser)

        self.parser = config_parser

        # set scanner strategy
        if isinstance(scanner_strategy, ScannerStrategy):
            self.scanner_strategy = scanner_strategy
        else:
            raise InvalidScannerStrategyException("error invalid strategy")

        # make sure the sample directory exists and is empty
        os.makedirs(MALWARE_DIR, exist_ok=True)
        for leftover in glob.glob(os.path.join(MALWARE_DIR, "*")):
            if os.path.isfile(leftover):
                os.unlink(leftover)

        # startup checks
        self.scanner_strategy.startup(self.engines)

    def scan(self, path, max_speed=AV_SPEED.ALL, allow_internet=False, event_handlers=None):
        event_handlers = event_handlers or {}
        if not os.path.exists(path):
            raise Exception("Path not found")

        # register events if required
        if len(event_handlers) != 0:
            for event, handlers in event_handlers.items():
                for handler in handlers:
                    self.scanner_strategy.on(event, path, handler)

        scan_promises = dict()
        for engine_class in self.engines:
            # create engine instance
            engine = engine_class(self.parser)

            if engine.is_disabled():
                continue

            if engine.container_requires_internet is True and not allow_internet:
                print("[{0}] Skipping. Internet policy doesn't match".format(engine.name))
                continue

            if max_speed is None or engine.speed.value <= max_speed.value:
                engine_promise = self.scanner_strategy.scan(engine, path)
                scan_promises[engine] = engine_promise
            else:
                print("[{0}] Skipping scan. Too slow! AV: {1} Max: {2}".format(engine.name, engine.speed.value,
                                                                               max_speed.value))
                continue

        scan_promise = MultiActionPromise(engine_promises=scan_promises)

        # unregister events post scan
        if len(event_handlers) != 0:
            for event, handlers in event_handlers.items():
                for handler in handlers:
                    def unsubscribe(_res, event=event, handler=handler):
                        self.scanner_strategy.unsubscribe_event_handler(event, path, handler)

                    scan_promise.then(unsubscribe, unsubscribe)

        return scan_promise

    def scan_buffer(self, buf, max_speed=AV_SPEED.ALL, allow_internet=False, event_handlers=None):
        with NamedTemporaryFile(delete=False, dir=MALWARE_DIR) as f:
            f.write(buf)

        fname = f.name
        os.chmod(fname, SAMPLE_FILE_MODE)

        scan_promise = self.scan(fname, max_speed, allow_internet, event_handlers)

        # unlink temp file if scan is done
        scan_promise.then(
            lambda res: self._unlink_temporary_file(fname),
            lambda res: self._unlink_temporary_file(fname)
        )

        return scan_promise

    def _unlink_temporary_file(self, fname):
        try:
            os.unlink(fname)
        except FileNotFoundError:
            pass

    def get_scanners_state(self):
        scanners = {}
        for engine_class in self.engines:
            # create engine instance
            engine = engine_class(self.parser)

            scanners[engine.name] = not engine.is_disabled()

        return scanners

    def get_scanners(self):
        scanners = {}
        for engine_class in self.engines:
            # create engine instance
            engine = engine_class(self.parser)

            if engine.is_disabled():
                continue

            scanners[engine.name] = {
                'signature_version': self.scanner_strategy.get_signature_version(engine),
                'plugin_type': engine.plugin_type,
                'has_internet': engine.container_requires_internet
            }

        return scanners

    def update(self):
        return self.scanner_strategy.update()


def extract_json_object(output):
    """Return the JSON object embedded in a plugin's output.

    Plugins sometimes print warnings before or after their JSON report.
    """
    start = output.find("{")
    end = output.rfind("}")
    if start == -1 or end == -1 or end - start + 1 < MIN_JSON_RESPONSE_LENGTH:
        raise ValueError("non json result: {0}".format(output.strip()[:500]))
    return output[start:end + 1]
