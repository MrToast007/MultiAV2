"""Naming and building the scanner images MultiAV runs.

Images are built from the Dockerfiles in multiav/plugins (one folder per
engine, shared build context) and tagged multiav/<engine>:<tag>.
"""
import os
import shlex

IMAGE_REPOSITORY = "multiav"
PLUGINS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "plugins")
REMOTE_CONTEXT_PREFIXES = ("http://", "https://", "git@", "git://", "ssh://")


def image_ref(container_name, tag=None):
    name = "{0}/{1}".format(IMAGE_REPOSITORY, container_name)
    return "{0}:{1}".format(name, tag) if tag else name


def image_name_without_tag(image):
    return image.split(":", 1)[0]


def is_remote_context(build_context):
    return build_context.startswith(REMOTE_CONTEXT_PREFIXES)


def resolve_build_context(cfg_parser):
    """Where Dockerfiles are built from: a local folder or a git URL with a subdirectory.

    The default is the plugins folder shipped with this package. Hosts created by
    docker-machine cannot see that folder, so auto-scale setups set
    PLUGIN_BUILD_CONTEXT to a git URL such as https://github.com/<you>/MultiAV2.git#main:multiav/plugins
    """
    configured = (cfg_parser.gets("MULTIAV", "PLUGIN_BUILD_CONTEXT", "") or "").strip()
    return configured or PLUGINS_DIR


def plugin_folder(engine):
    return engine.plugin_folder or engine.container_name


def dockerfile_path(build_context, folder):
    relative = "{0}/Dockerfile".format(folder)
    if is_remote_context(build_context):
        # for remote contexts docker resolves -f inside the context
        return relative
    return os.path.join(build_context, folder, "Dockerfile")


def _build_args(build_params):
    args = []
    for key, value in build_params.items():
        args += ["--build-arg", "{0}={1}".format(key, value)]
    return args


def build_image_command(engine, refresh=False):
    """Return the docker build command (one string, shell-quoted) for an engine's :latest image.

    refresh=True rebuilds without the layer cache so vendor downloads are fetched again.
    """
    args = ["docker", "build", "--pull", "--tag", image_ref(engine.container_name, "latest")]
    if refresh:
        args.append("--no-cache")
    args += _build_args(engine.container_build_params)

    if engine.container_build_url_override:
        # a full build context of its own with the Dockerfile at its root
        args.append(engine.container_build_url_override)
    else:
        build_context = resolve_build_context(engine.cfg_parser)
        args += ["-f", dockerfile_path(build_context, plugin_folder(engine)), build_context]
    return shlex.join(args)
