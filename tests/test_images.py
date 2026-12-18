import os
import shlex

import pytest

from multiav import images
from multiav.core import ENGINE_CLASSES, CClamAVMalicePlugin, CWindowsDefenderMalicePlugin
from tests.helpers.fakes import make_config


def test_image_ref_should_use_multiav_repository():
    assert images.image_ref("clamav") == "multiav/clamav"
    assert images.image_ref("clamav", "current") == "multiav/clamav:current"


@pytest.mark.parametrize("engine_class", ENGINE_CLASSES, ids=lambda engine_class: engine_class.__name__)
def test_every_engine_should_have_a_dockerfile_and_engine_module(engine_class):
    folder = os.path.join(images.PLUGINS_DIR, images.plugin_folder(engine_class(make_config(""))))
    assert os.path.isfile(os.path.join(folder, "Dockerfile"))
    assert os.path.isfile(os.path.join(folder, "engine.py"))


def test_local_build_should_use_packaged_plugins_folder_as_context():
    engine = CClamAVMalicePlugin(make_config(""))
    args = shlex.split(images.build_image_command(engine))

    assert args[:5] == ["docker", "build", "--pull", "--tag", "multiav/clamav:latest"]
    assert args[-3:] == ["-f", os.path.join(images.PLUGINS_DIR, "clamav", "Dockerfile"), images.PLUGINS_DIR]
    assert "--no-cache" not in args


def test_refresh_build_should_skip_layer_cache():
    engine = CClamAVMalicePlugin(make_config(""))
    assert "--no-cache" in shlex.split(images.build_image_command(engine, refresh=True))


def test_remote_context_should_resolve_dockerfile_inside_the_context():
    url = "https://github.com/example/MultiAV2.git#main:multiav/plugins"
    engine = CWindowsDefenderMalicePlugin(make_config("[MULTIAV]\nPLUGIN_BUILD_CONTEXT={0}\n".format(url)))
    args = shlex.split(images.build_image_command(engine))
    assert args[-3:] == ["-f", "windows-defender/Dockerfile", url]


def test_build_url_override_should_be_used_as_whole_context():
    engine = CClamAVMalicePlugin(make_config("[ClamAV]\nDOCKER_BUILD_URL_OVERRIDE=https://example.com/clam.git\n"))
    args = shlex.split(images.build_image_command(engine))
    assert args[-1] == "https://example.com/clam.git"
    assert "-f" not in args


def test_build_command_should_keep_paths_with_spaces_intact(tmp_path):
    context = str(tmp_path / "my plugins")
    engine = CClamAVMalicePlugin(make_config("[MULTIAV]\nPLUGIN_BUILD_CONTEXT={0}\n".format(context)))
    engine.container_build_params["NOTE"] = "two words"

    args = shlex.split(images.build_image_command(engine))

    assert args[-1] == context
    assert "NOTE=two words" in args
