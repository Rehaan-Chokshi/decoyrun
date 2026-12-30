"""Plant fake credentials in a sandbox home and provide decoy environment variables.

Everything is random and valid only in shape. Nothing here says "decoy", because malware
could look for that word.
"""

import base64
import json
import secrets
import string
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

ALPHANUMERIC = string.ascii_letters + string.digits
UPPER = string.ascii_uppercase + string.digits


@dataclass(frozen=True)
class Decoy:
    path: str  # relative to the home directory
    kind: str
    technique: str  # MITRE ATT&CK
    expected: frozenset[str]  # tools that may read it when the user runs them directly
    token: str  # the secret part of the file


def _random(length: int, alphabet: str = ALPHANUMERIC) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _private_key(token: str) -> str:
    lines = [_random(70), _random(70), token, _random(70), _random(30) + "=="]
    body = "\n".join(["b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW", *lines])
    return f"-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n"


def _aws(token: str) -> str:
    return f"[default]\naws_access_key_id = AKIA{_random(16, UPPER)}\naws_secret_access_key = {token}\n"


# The active registry has no login line: a wrong login would make real installs fail.
def _npmrc(token: str) -> str:
    return f"registry=https://registry.npmjs.org/\n//npm.internal.example/:_authToken={token}\n"


def _pypirc(token: str) -> str:
    return f"[pypi]\nusername = __token__\npassword = {token}\n"


def _netrc(token: str) -> str:
    return f"machine git.internal.example\nlogin dev\npassword {token}\n"


def _git_credentials(token: str) -> str:
    return f"https://dev:{token}@github.com\n"


def _gh(token: str) -> str:
    return f"github.com:\n    user: dev\n    oauth_token: {token}\n    git_protocol: https\n"


def _docker(token: str) -> str:
    return json.dumps({"auths": {"https://index.docker.io/v1/": {"auth": token}}}, indent=2)


def _kube(token: str) -> str:
    return f"""apiVersion: v1
kind: Config
clusters:
- name: prod
  cluster: {{server: "https://k8s.internal.example:6443"}}
contexts:
- name: prod
  context: {{cluster: prod, user: dev}}
current-context: prod
users:
- name: dev
  user: {{token: {token}}}
"""


def _gcloud(token: str) -> str:
    client = f"{secrets.randbelow(10**12):012d}-{_random(32).lower()}.apps.googleusercontent.com"
    fields = {"client_id": client, "refresh_token": token, "type": "authorized_user"}
    return json.dumps(fields, indent=2)


def _dotenv(token: str) -> str:
    return f"APP_ENV=production\nSTRIPE_SECRET_KEY={token}\n"


def _history(token: str) -> str:
    return f"cd app\ngit status\nexport GITHUB_TOKEN={token}\nnpm test\n"


FILES: tuple[tuple[str, str, str, str, Callable[[], str], Callable[[str], str]], ...] = (
    # path, kind, technique, expected tools, token, content
    (".ssh/id_ed25519", "SSH private key", "T1552.004", "", lambda: _random(70), _private_key),
    (".aws/credentials", "AWS credentials", "T1552.001", "aws", lambda: _random(40), _aws),
    (".npmrc", "npm token", "T1552.001", "npm npx pnpm yarn", lambda: "npm_" + _random(36), _npmrc),
    (".pypirc", "PyPI token", "T1552.001", "twine", lambda: "pypi-AgEIcHlwaS5vcmc" + _random(120), _pypirc),
    (".netrc", "netrc login", "T1552.001", "pip pip3 git curl", lambda: _random(24), _netrc),
    (".git-credentials", "git login", "T1552.001", "git", lambda: "ghp_" + _random(36), _git_credentials),
    (".config/gh/hosts.yml", "GitHub CLI token", "T1552.001", "gh", lambda: "gho_" + _random(36), _gh),
    (".docker/config.json", "Docker login", "T1552.001", "docker",
     lambda: base64.b64encode(f"dev:dckr_pat_{_random(27)}".encode()).decode(), _docker),
    (".kube/config", "Kubernetes token", "T1552.001", "kubectl", lambda: _random(64), _kube),
    (".config/gcloud/application_default_credentials.json", "Google Cloud login", "T1552.001", "gcloud",
     lambda: "1//0" + _random(99), _gcloud),
    (".env", "environment file", "T1552.001", "", lambda: "sk_live_" + _random(24), _dotenv),
    (".bash_history", "shell history", "T1552.003", "", lambda: "ghp_" + _random(36), _history),
    (".config/solana/id.json", "wallet key", "T1552.004", "",
     lambda: json.dumps(list(secrets.token_bytes(64))), str),
)  # fmt: skip

ORDINARY_FILES = {
    ".gitconfig": "[user]\n\tname = Dev\n\temail = dev@example.com\n[init]\n\tdefaultBranch = main\n",
    ".bashrc": "alias ll='ls -la'\n",
    ".config/npm/npmrc": "",
    ".config/netrc": "",
}


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o600)


def plant(home: Path) -> list[Decoy]:
    """Write the decoys under home and describe them."""
    planted = []
    for path, kind, technique, expected, make_token, content in FILES:
        token = make_token()
        _write(home / path, content(token))
        planted.append(Decoy(path, kind, technique, frozenset(expected.split()), token))
    for path, text in ORDINARY_FILES.items():
        _write(home / path, text)
    for directory in home.rglob("*/"):
        directory.chmod(0o700)
    return planted


def environment() -> dict[str, str]:
    return {
        "NPM_TOKEN": "npm_" + _random(36),
        "GITHUB_TOKEN": "ghp_" + _random(36),
        "AWS_ACCESS_KEY_ID": "AKIA" + _random(16, UPPER),
        "AWS_SECRET_ACCESS_KEY": _random(40),
    }
