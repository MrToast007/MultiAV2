"""NIST NSRL lookup against a local RDSv3 SQLite database.

The database is too large to bake into the image (the modern minimal set is
about 18 GB zipped), so MultiAV mounts it read-only at DATABASE_PATH.
"""
import os
import sqlite3

from multiav_plugin.process import EngineError

NAME = "nsrl"
KIND = "lookup"
DATABASE_PATH = os.environ.get("MULTIAV_NSRL_DATABASE", "/opt/nsrl/rds.db")
HASH_COLUMN_BY_LENGTH = {32: "md5", 40: "sha1", 64: "sha256"}
MAX_ROWS = 10


def _connect():
    if not os.path.isfile(DATABASE_PATH):
        raise EngineError("NSRL database not mounted; set DATABASE_PATH in the [NSRL] section of config.cfg")
    try:
        return sqlite3.connect("file:{0}?mode=ro".format(DATABASE_PATH), uri=True)
    except sqlite3.Error as err:
        raise EngineError("cannot open NSRL database: {0}".format(err)) from err


def engine_version():
    connection = _connect()
    try:
        row = connection.execute("SELECT version FROM VERSION LIMIT 1").fetchone()
    except sqlite3.Error:
        row = None
    finally:
        connection.close()
    return "RDS {0}".format(row[0]) if row else "RDSv3"


def find_files(connection, hash_value):
    column = HASH_COLUMN_BY_LENGTH[len(hash_value)]
    # column comes from a fixed mapping, the hash value is a bound parameter
    query = "SELECT * FROM FILE WHERE {0} = ? LIMIT {1}".format(column, MAX_ROWS)
    cursor = connection.execute(query, (hash_value.upper(),))
    names = [description[0] for description in cursor.description]
    return [dict(zip(names, row)) for row in cursor.fetchall()]


def lookup(hash_value, timeout):
    connection = _connect()
    try:
        files = find_files(connection, hash_value)
    except sqlite3.Error as err:
        raise EngineError("NSRL query failed: {0}".format(err)) from err
    finally:
        connection.close()
    return {"found": bool(files), "files": files}
