"""Shared runtime for MultiAV scanner images.

Every image installs this package and one engine module (``engine.py``). The
``avscan`` command speaks the protocol MultiAV expects from a scanner image:
scan a file, look up a hash, update signatures, idle for ``docker exec`` and
print its version.
"""
