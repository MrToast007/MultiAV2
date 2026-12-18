import configparser
import os
import re

GLOBAL_SECTION = "MULTIAV"
ENV_PREFIX = "MULTIAV_"


class SafeConfigParserExtended(configparser.ConfigParser):
    """Config parser with defaults and environment variable overrides.

    Any option can be overridden with an environment variable so secrets
    don't have to live in config.cfg:
      - [MULTIAV] options: MULTIAV_<OPTION>, e.g. MULTIAV_DATABASE_PASSWORD
      - plugin options: MULTIAV_<SECTION>_<OPTION>, e.g. MULTIAV_VIRUSTOTAL_API_KEY
    """

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("interpolation", None)
        super().__init__(*args, **kwargs)

    @staticmethod
    def env_name(section, option):
        if section == GLOBAL_SECTION:
            return ENV_PREFIX + option.upper()
        # e.g. [ICAP:ESET] URL -> MULTIAV_ICAP_ESET_URL
        section_part = re.sub(r"[^A-Z0-9]+", "_", section.upper()).strip("_")
        return ENV_PREFIX + section_part + "_" + option.upper()

    def _env_override(self, section, option):
        return os.environ.get(self.env_name(section, option))

    def get(self, section, option, *args, **kwargs):
        override = self._env_override(section, option)
        if override is not None:
            return override
        return super().get(section, option, *args, **kwargs)

    def has_option(self, section, option):
        if self._env_override(section, option) is not None:
            return True
        return super().has_option(section, option)

    def gets(self, section, option, default):
        if self.has_option(section, option):
            return self.get(section, option)
        return default
