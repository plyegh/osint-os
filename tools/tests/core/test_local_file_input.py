"""`osint run ./file`: explicit local paths become file / image entities (install-test finding)."""
from osint_os.core.case import local_file_entity


def test_explicit_paths(tmp_path, monkeypatch):
    f = tmp_path / "notes.txt"
    f.write_text("x")
    img = tmp_path / "Photo.JPG"
    img.write_bytes(b"\xff\xd8\xff")
    e = local_file_entity(str(f))
    assert e is not None and e.type == "file" and e.value == "notes.txt" and e.attrs["path"] == str(f)
    e = local_file_entity("file:" + str(img))
    assert e is not None and e.type == "image"
    monkeypatch.chdir(tmp_path)
    assert local_file_entity("./notes.txt").attrs["path"] == str(f.resolve())


def test_not_a_path_or_missing(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "example.com").write_text("x")
    assert local_file_entity("example.com") is None          # bare names stay domains etc.
    assert local_file_entity(str(tmp_path / "missing.txt")) is None
    assert local_file_entity(str(tmp_path)) is None          # directories are not files
    assert local_file_entity("/") is None


def test_write_private_keeps_existing_parent_mode(tmp_path):
    """`osint report -o /tmp/r.md` failed with EPERM: the writer chmod-ed the existing parent."""
    import os

    from osint_os.core.fsutil import write_private

    shared = tmp_path / "shared"
    shared.mkdir(mode=0o755)
    os.chmod(shared, 0o1777)
    write_private(shared / "r.md", b"x")
    assert (shared.stat().st_mode & 0o7777) == 0o1777
    assert ((shared / "r.md").stat().st_mode & 0o777) == 0o600
    write_private(tmp_path / "new" / "sub" / "r.md", b"x")
    assert ((tmp_path / "new" / "sub").stat().st_mode & 0o777) == 0o700
