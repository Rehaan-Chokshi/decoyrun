import configparser
import json

from decoyrun import decoys


def test_every_decoy_holds_its_token_and_is_private(tmp_path):
    planted = decoys.plant(tmp_path)
    assert len(planted) == len(decoys.FILES)
    for decoy in planted:
        file = tmp_path / decoy.path
        assert decoy.token in file.read_text()
        assert file.stat().st_mode & 0o777 == 0o600
        assert file.parent == tmp_path or file.parent.stat().st_mode & 0o777 == 0o700


def test_nothing_reveals_the_trap(tmp_path):
    decoys.plant(tmp_path)
    text = "".join(p.read_text() for p in tmp_path.rglob("*") if p.is_file()).lower()
    assert "decoy" not in text and "fake" not in text


def test_tokens_differ_between_runs(tmp_path):
    first, second = decoys.plant(tmp_path / "a"), decoys.plant(tmp_path / "b")
    assert not {d.token for d in first} & {d.token for d in second}
    assert not set(decoys.environment().values()) & set(decoys.environment().values())


def test_files_parse_as_their_real_formats(tmp_path):
    decoys.plant(tmp_path)
    aws = configparser.ConfigParser()
    aws.read(tmp_path / ".aws/credentials")
    assert len(aws["default"]["aws_access_key_id"]) == 20
    assert "auths" in json.loads((tmp_path / ".docker/config.json").read_text())
    assert len(json.loads((tmp_path / ".config/solana/id.json").read_text())) == 64
