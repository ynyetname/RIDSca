from scripts.deploy_hf import deployment_files


def test_deploy_excludes_secrets_and_uploads(tmp_path):
    (tmp_path / "app.py").write_text("pass")
    (tmp_path / ".env").write_text("TOKEN=secret")
    (tmp_path / ".streamlit").mkdir()
    (tmp_path / ".streamlit/secrets.toml").write_text('token="secret"')
    (tmp_path / ".streamlit/config.toml").write_text("")
    (tmp_path / "local_data").mkdir()
    (tmp_path / "local_data/private.json").write_text("{}")
    result = [p.relative_to(tmp_path).as_posix() for p in deployment_files(tmp_path)]
    assert "app.py" in result and ".streamlit/config.toml" in result
    assert ".env" not in result and ".streamlit/secrets.toml" not in result
    assert "local_data/private.json" not in result


def test_deploy_excludes_local_notes(tmp_path):
    (tmp_path / "docs").mkdir()
    for name in ["ARCHITECTURE.md", "ROADMAP.md", "AI_TEXT.md"]:
        (tmp_path / "docs" / name).write_text("x")
    for name in ["README.md", "CLAUDE.md", "DEVELOPMENT_LOG.md", "FEATURE_TRACKER.md", "PROJECT_OVERVIEW.md"]:
        (tmp_path / name).write_text("x")
    result = {p.relative_to(tmp_path).as_posix() for p in deployment_files(tmp_path)}
    assert result == {"docs/ARCHITECTURE.md", "README.md"}
