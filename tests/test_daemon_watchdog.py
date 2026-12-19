import subprocess

import pytest

from soc_toolkit import daemon_watchdog as dog


@pytest.fixture
def fake_run(monkeypatch):
    """Sustituye subprocess.run y registra las llamadas."""
    calls = []
    monkeypatch.setattr(dog.shutil, "which", lambda _: "/usr/bin/systemctl")

    def install(stdout="", returncode=0, error=None):
        def run(args, **kwargs):
            calls.append((args, kwargs))
            if error:
                raise error
            return subprocess.CompletedProcess(args, returncode, stdout, "fallo")

        monkeypatch.setattr(dog.subprocess, "run", run)
        return calls

    return install


@pytest.mark.parametrize(
    "name",
    ["cron;ls", "cron ls", "$(id)", "../ssh", "-H", "--help", "cron\n", "a|b", "", "a" * 65],
)
def test_rejects_dangerous_names_without_running(fake_run, name, capsys):
    calls = fake_run()
    with pytest.raises(ValueError):
        dog.check_service(name)
    assert calls == []


def test_cli_rejects_injection_before_checking_anything(fake_run, capsys):
    calls = fake_run()
    assert dog.main(["ssh", "cron;ls"]) == 2
    assert calls == []
    assert "cron;ls" in capsys.readouterr().err


@pytest.mark.parametrize("name", ["ssh", "cron", "docker", "ssh.socket", "getty@tty1"])
def test_accepts_valid_names(name):
    assert dog.validate_service(name) == name


def test_runs_without_shell_and_with_timeout(fake_run):
    calls = fake_run("LoadState=loaded\nActiveState=active\nSubState=running\n")
    assert dog.check_service("cron")["state"] == "active"
    args, kwargs = calls[0]
    assert args[:3] == ["/usr/bin/systemctl", "show", "cron"]
    assert kwargs["shell"] is False and kwargs["timeout"] == 5


@pytest.mark.parametrize(
    ("stdout", "state"),
    [
        ("LoadState=loaded\nActiveState=inactive\nSubState=dead\n", "inactive"),
        ("LoadState=not-found\nActiveState=inactive\nSubState=dead\n", "not-found"),
        ("", "error"),
    ],
)
def test_other_states_return_one(fake_run, stdout, state):
    fake_run(stdout)
    assert dog.check_service("ssh")["state"] == state
    assert dog.main(["ssh"]) == 1


def test_timeout(fake_run):
    fake_run(error=subprocess.TimeoutExpired("systemctl", 5))
    assert dog.check_service("ssh")["state"] == "timeout"


def test_without_systemctl(monkeypatch):
    monkeypatch.setattr(dog.shutil, "which", lambda _: None)
    assert dog.check_service("ssh")["state"] == "error"
