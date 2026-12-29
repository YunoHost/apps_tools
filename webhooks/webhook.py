#!/usr/bin/env python3

import sys
import tomlkit
import hashlib
import argparse
import datetime
import hmac
import shlex
from functools import cache
import tempfile
import aiohttp
import logging
from pathlib import Path
import re
import requests
from urllib.parse import urlparse

from typing import Optional
from git import Actor, Repo, GitCommandError
from sanic import HTTPResponse, Request, Sanic, response

# add apps/tools to sys.path
sys.path.insert(0, str(Path(__file__).parent.parent))

from appslib import get_apps_repo
from readme_generator.make_readme import generate_READMEs

TOOLS_DIR = Path(__file__).resolve().parent.parent

DEBUG = False
UNSAFE = False

APP = Sanic(__name__)


@cache
def github_webhook_secret() -> str:
    return (
        (TOOLS_DIR / ".github_webhook_secret")
        .open("r", encoding="utf-8")
        .read()
        .strip()
    )


@cache
def github_login() -> str:
    return (TOOLS_DIR / ".github_login").open("r", encoding="utf-8").read().strip()


@cache
def github_token() -> str:
    return (TOOLS_DIR / ".github_token").open("r", encoding="utf-8").read().strip()


@cache
def github_token_membership() -> str:
    return (
        (TOOLS_DIR / ".github_token_membership")
        .open("r", encoding="utf-8")
        .read()
        .strip()
    )


@cache
def github_token_invitations() -> str:
    return (
        (TOOLS_DIR / ".github_token_invitations")
        .open("r", encoding="utf-8")
        .read()
        .strip()
    )


@APP.route("/github", methods=["GET"])
async def github_get(request: Request) -> HTTPResponse:
    return response.text(
        "You aren't supposed to go on this page using a browser, it's for webhooks push instead."
    )


@APP.route("/github", methods=["POST"])
async def github_post(request: Request) -> HTTPResponse:
    if UNSAFE:
        logging.warning("Unsafe webhook!")
    elif signatures_reply := check_webhook_signatures(request):
        return signatures_reply

    event = request.headers.get("X-Github-Event")
    if event == "push":
        return on_push(request)

    if event == "issue_comment":
        infos = request.json
        valid_pr_comment = (
            infos["action"] == "created"
            and infos["issue"]["state"] == "open"
            and "pull_request" in infos["issue"]
        )
        pr_infos = await get_pr_infos(request)

        if valid_pr_comment and pr_infos:
            return on_pr_comment(request, pr_infos)
        else:
            return response.empty()

    return response.json({"error": f"Unknown event '{event}'"}, 422)


async def get_pr_infos(request: Request) -> dict:
    pr_infos_url = request.json["issue"].get("pull_request", {}).get("url")
    if not pr_infos_url:
        return {}
    async with aiohttp.ClientSession() as session:
        async with session.get(pr_infos_url) as resp:
            pr_infos = await resp.json()
    return pr_infos


def check_webhook_signatures(request: Request) -> Optional[HTTPResponse]:
    header_signature = request.headers.get("X-Hub-Signature")
    if header_signature is None:
        logging.error("no header X-Hub-Signature")
        return response.json({"error": "No X-Hub-Signature"}, 403)

    sha_name, signature = header_signature.split("=")
    if sha_name != "sha1":
        logging.error("signing algo isn't sha1, it's '%s'" % sha_name)
        return response.json({"error": "Signing algorightm is not sha1 ?!"}, 501)

    # HMAC requires the key to be bytes, but data is string
    mac = hmac.new(
        github_webhook_secret().encode(), msg=request.body, digestmod=hashlib.sha1
    )

    if not hmac.compare_digest(str(mac.hexdigest()), str(signature)):
        return response.json({"error": "Bad signature ?!"}, 403)
    return None


def on_push(request: Request) -> HTTPResponse:
    data = request.json
    repository = data["repository"]["full_name"]
    branch = data["ref"].split("/", 2)[2]

    if not repository.startswith("YunoHost-Apps/"):
        return response.empty()

    logging.info(f"{repository} -> branch '{branch}'")

    need_push = False
    with tempfile.TemporaryDirectory() as folder_str:
        folder = Path(folder_str)
        repo = Repo.clone_from(
            f"https://{github_login()}:{github_token()}@github.com/{repository}",
            to_path=folder,
        )

        # First rebase the testing branch if possible
        if branch in ["main", "master", "testing"]:
            result = git_repo_rebase_testing_fast_forward(repo)
            need_push = need_push or result

        repo.git.checkout(branch)

        result = False
        if not "no_readme" in repo.head.commit.message:
            result = generate_and_commit_readmes(repo)

        need_push = need_push or result

        if not need_push:
            logging.debug("nothing to do")
            return response.text("nothing to do")

        logging.debug(f"Pushing {repository}")
        repo.remote().push(quiet=False, all=True)

    return response.text("ok")


def on_pr_comment(request: Request, pr_infos: dict) -> HTTPResponse:
    fullbody = request.json["comment"]["body"]
    body = fullbody.strip()[:100].lower()

    # Check the comment contains proper keyword trigger
    SECURITY_COMMANDS = ["!security"]
    if any(
        line.lower().strip().startswith(f"{command} ")
        or line.lower().strip() == command
        for command in SECURITY_COMMANDS
        for line in fullbody.splitlines()
    ):
        return add_security_advisory(request, pr_infos)

    BUMP_REV_COMMANDS = ["!bump", "!new_revision", "!newrevision"]
    if any(trigger.lower() in body for trigger in BUMP_REV_COMMANDS):
        return bump_revision(request, pr_infos)

    CHANGELOG_COMMANDS = ["!changelog", "!pre_upgrade", "!preupgrade"]
    if any(trigger.lower() in body for trigger in CHANGELOG_COMMANDS):
        changelog = ""
        for command in CHANGELOG_COMMANDS:
            try:
                changelog = (
                    re.search(f"{command}\s*(.*)", fullbody, re.DOTALL)
                    .group(1)
                    .rstrip()
                )
            except:
                pass
        return add_changelog(request, pr_infos, changelog)

    REJECT_WISHLIST_COMMANDS = ["!reject", "!nope"]
    if any(trigger.lower() in body for trigger in REJECT_WISHLIST_COMMANDS):
        reason = ""
        for command in REJECT_WISHLIST_COMMANDS:
            try:
                reason = re.search(f"{command} (.*)", fullbody).group(1).rstrip()
            except:
                pass
        return reject_wishlist(request, pr_infos, reason)

    INVITE_COMMANDS = ["!invite", "!allezviensonestbien"]
    if any(trigger.lower() in body for trigger in INVITE_COMMANDS):
        user = ""
        for command in INVITE_COMMANDS:
            try:
                invitee = re.search(f"{command} @?(\S+)", fullbody).group(1).rstrip()
            except:
                pass
        return invite(request, pr_infos, invitee)

    return response.empty()


def parse_security_command(fullbody: str) -> dict:
    command_line = next(
        (
            line.strip()
            for line in fullbody.splitlines()
            if line.lower().strip() == "!security"
            or line.lower().strip().startswith("!security ")
        ),
        None,
    )
    if command_line is None:
        raise ValueError("The command must start with !security.")

    try:
        arguments = shlex.split(command_line)[1:]
    except ValueError as error:
        raise ValueError(f"Unable to parse the command: {error}") from error

    advisory_date = None
    date_index = next(
        (
            index
            for index, argument in enumerate(arguments)
            if argument == "--date" or argument.startswith("--date=")
        ),
        None,
    )
    if date_index is not None:
        if arguments[date_index] == "--date":
            if date_index + 1 >= len(arguments):
                raise ValueError("--date requires a value in YYYY-MM-DD format.")
            advisory_date = arguments.pop(date_index + 1)
        else:
            advisory_date = arguments[date_index].partition("=")[2]
        arguments.pop(date_index)

        try:
            parsed_date = datetime.date.fromisoformat(advisory_date)
        except ValueError as error:
            raise ValueError("--date must use a valid YYYY-MM-DD date.") from error
        if parsed_date.isoformat() != advisory_date:
            raise ValueError("--date must use a valid YYYY-MM-DD date.")
    else:
        advisory_date = datetime.date.today().isoformat()

    level = "danger"
    if arguments and arguments[0].lower() in {"danger", "warning"}:
        level = arguments.pop(0).lower()

    url_index = next(
        (
            index
            for index, argument in enumerate(arguments)
            if urlparse(argument).scheme in {"http", "https"}
        ),
        None,
    )
    if url_index is None:
        raise ValueError("Please provide at least one HTTP(S) reference URL.")

    title = " ".join(arguments[:url_index]).strip()
    more_infos = arguments[url_index:]
    if not title:
        raise ValueError("Please provide a short advisory description before the URL.")
    if any(
        urlparse(url).scheme not in {"http", "https"} or not urlparse(url).netloc
        for url in more_infos
    ):
        raise ValueError("All arguments after the description must be valid HTTP(S) URLs.")

    return {
        "date": advisory_date,
        "level": level,
        "title": title,
        "more_infos": more_infos,
    }


def append_security_advisory(
    security,
    app_id: str,
    app_name: str,
    title: str,
    more_infos: list[str],
    fixed_in_version: str,
    level: str,
    advisory_date: str,
) -> None:
    apps = security["apps"]
    if app_id not in apps:
        apps[app_id] = tomlkit.aot()

    advisory = tomlkit.table()
    advisory["date"] = advisory_date
    advisory["title"] = f"{app_name} / {title}"
    advisory["more_infos"] = more_infos
    advisory["fixed_in_version"] = fixed_in_version
    advisory["level"] = level
    apps[app_id].append(advisory)


def security_notice_for(command: dict) -> str:
    return (
        "This update fixes a security issue affecting earlier package versions.\n\n"
        f"{command['title']}\n\n"
        "More information:\n"
        + "".join(f"- {url}\n" for url in command["more_infos"])
    )


def append_pre_upgrade_message(path: Path, message: str) -> bool:
    path.parent.mkdir(parents=True, exist_ok=True)
    existing = path.read_text(encoding="utf-8") if path.exists() else ""
    if message in existing:
        return False

    with path.open("a", encoding="utf-8") as stream:
        if existing:
            stream.write("\n")
        stream.write(message)
    return True


def update_pr_branch(
    repo: Repo,
    repository: str,
    branch: str,
    update,
    attempts: int = 3,
    remote_url: str | None = None,
) -> bool:
    assert repo.working_tree_dir is not None
    worktree = Path(repo.working_tree_dir)
    repo.remote().set_url(
        remote_url
        or f"https://{github_login()}:{github_token()}@github.com/{repository}"
    )

    for attempt in range(attempts):
        repo.git.fetch("origin", branch)
        repo.git.reset("--hard", f"origin/{branch}")

        changed_path, commit_message = update(worktree)
        if changed_path is None:
            return False

        repo.git.add(str(changed_path))
        repo.index.commit(
            commit_message,
            author=Actor("yunohost-bot", "yunohost@yunohost.org"),
        )

        try:
            repo.git.push(
                "origin",
                f"HEAD:refs/heads/{branch}",
            )
            return True
        except GitCommandError:
            if attempt + 1 == attempts:
                raise
            logging.info(
                f"Concurrent update to {repository}:{branch}; retrying "
                f"({attempt + 1}/{attempts - 1})"
            )

    return False


def is_yunohost_apps_member(user: str) -> bool:
    with requests.Session() as session:
        session.headers.update({"Authorization": f"token {github_token_membership()}"})
        result = session.get(
            f"https://api.github.com/orgs/YunoHost-Apps/members/{user}"
        )

    if result.status_code == 204:
        return True
    if result.status_code == 404:
        return False
    result.raise_for_status()
    return False


def comment_on_issue(comments_url: str, body: str) -> None:
    with requests.Session() as session:
        session.headers.update({"Authorization": f"token {github_token()}"})
        result = session.post(comments_url, json={"body": body})
        result.raise_for_status()


def security_command_error(request: Request, message: str) -> HTTPResponse:
    comments_url = request.json["issue"]["comments_url"]
    comment_on_issue(
        comments_url,
        f"Unable to process `!security`: {message}\n\n"
        "Usage: `!security [danger|warning] [--date YYYY-MM-DD] "
        "<description> <URL> [<URL> ...]`",
    )
    return response.text(message)


def add_security_advisory(request: Request, pr_infos: dict) -> HTTPResponse:
    data = request.json
    repository = data["repository"]["full_name"]
    if not repository.startswith("YunoHost-Apps/"):
        return response.empty()

    user = data["comment"]["user"]["login"]
    author_association = data["comment"]["author_association"]
    if author_association not in {"OWNER", "MEMBER"} and not is_yunohost_apps_member(
        user
    ):
        logging.warning(
            f"Ignoring !security from {user}, who is not a YunoHost-Apps member"
        )
        return response.empty()

    try:
        command = parse_security_command(data["comment"]["body"])
    except ValueError as error:
        return security_command_error(request, str(error))

    branch = pr_infos["head"]["ref"]
    base_revision = pr_infos["base"]["sha"]
    source_pr_url = pr_infos["html_url"]

    logging.info(
        f"Will add a security advisory for {repository} branch {branch}..."
    )
    try:
        with tempfile.TemporaryDirectory() as folder_str:
            folder = Path(folder_str)
            app_repo = Repo.clone_from(
                f"https://github.com/{repository}", to_path=folder
            )
            app_repo.git.checkout(branch)

            security_metadata = {}

            def update_security_notice(worktree: Path):
                base_manifest = tomlkit.loads(
                    app_repo.git.show(f"{base_revision}:manifest.toml")
                )
                manifest = tomlkit.load(
                    (worktree / "manifest.toml").open("r", encoding="utf-8")
                )
                app_id = str(manifest["id"])
                app_name = str(manifest["name"])
                affected_version = str(base_manifest["version"])
                fixed_in_version = str(manifest["version"])

                if str(base_manifest["id"]) != app_id:
                    raise ValueError("The app ID changed between the PR base and head.")
                if affected_version == fixed_in_version:
                    raise ValueError(
                        "The manifest version must change between the PR base and head."
                    )
                if "/" in fixed_in_version or fixed_in_version in {".", ".."}:
                    raise ValueError(
                        "The fixed manifest version cannot safely be used as a file "
                        "name."
                    )

                security_metadata.update(
                    app_id=app_id,
                    app_name=app_name,
                    affected_version=affected_version,
                    fixed_in_version=fixed_in_version,
                )
                pre_upgrade_file = (
                    worktree / "doc" / "PRE_UPGRADE.d" / f"{fixed_in_version}.md"
                )
                if not append_pre_upgrade_message(
                    pre_upgrade_file, security_notice_for(command)
                ):
                    return None, None
                return (
                    pre_upgrade_file.relative_to(worktree),
                    f"Add security advisory for {fixed_in_version}",
                )

            update_pr_branch(
                app_repo,
                repository,
                branch,
                update_security_notice,
            )

        catalog_pr_url = create_security_catalog_pr(
            app_id=security_metadata["app_id"],
            app_name=security_metadata["app_name"],
            command=command,
            affected_version=security_metadata["affected_version"],
            fixed_in_version=security_metadata["fixed_in_version"],
            source_pr_url=source_pr_url,
        )
    except ValueError as error:
        logging.warning(f"Invalid !security command for {repository}: {error}")
        return security_command_error(request, str(error))
    except KeyError:
        logging.exception(f"Missing manifest or webhook data for {repository}")
        return security_command_error(
            request, "The pull request or manifest is missing required data."
        )
    except GitCommandError:
        logging.error(f"A Git operation failed while processing {repository}")
        return security_command_error(
            request, "A Git operation failed; check the webhook service logs."
        )
    except requests.HTTPError as error:
        status = error.response.status_code if error.response is not None else "unknown"
        logging.error(
            f"A GitHub API request failed while processing {repository}: {status}"
        )
        return security_command_error(
            request, f"A GitHub API request failed with status {status}."
        )

    comment_on_issue(
        data["issue"]["comments_url"],
        f"Security advisory PR opened: {catalog_pr_url}\n\n"
        "A pre-upgrade security notice was added for "
        f"`{security_metadata['fixed_in_version']}`.",
    )
    return response.text("ok")


def create_security_catalog_pr(
    app_id: str,
    app_name: str,
    command: dict,
    affected_version: str,
    fixed_in_version: str,
    source_pr_url: str,
) -> str:
    repository = "YunoHost/apps"
    advisory_id = hashlib.sha256(
        f"{app_id}:{fixed_in_version}".encode("utf-8")
    ).hexdigest()[:12]
    catalog_branch = f"security-{advisory_id}"

    with tempfile.TemporaryDirectory() as folder_str:
        folder = Path(folder_str)
        repo = Repo.clone_from(f"https://github.com/{repository}", to_path=folder)
        repo.git.checkout("-B", catalog_branch, "origin/main")

        security_file = folder / "security.toml"
        security = tomlkit.load(security_file.open("r", encoding="utf-8"))
        append_security_advisory(
            security,
            app_id,
            app_name,
            command["title"],
            command["more_infos"],
            fixed_in_version,
            command["level"],
            command["date"],
        )
        security_file.write_text(tomlkit.dumps(security), encoding="utf-8")

        repo.git.add("security.toml")
        repo.index.commit(
            f"Add security advisory for {app_name}",
            author=Actor("yunohost-bot", "yunohost@yunohost.org"),
        )
        repo.remote().set_url(
            f"https://{github_login()}:{github_token()}@github.com/{repository}"
        )
        repo.git.push(
            "--set-upstream", "origin", f"{catalog_branch}:{catalog_branch}", force=True
        )

    pr_body = (
        f"Security advisory triggered from {source_pr_url}.\n\n"
        f"- Previously packaged version: `{affected_version}`\n"
        f"- Fixed package version: `{fixed_in_version}`\n"
        f"- A pre-upgrade security notice was added to the app PR.\n"
    )
    pr_data = {
        "title": f"Add security advisory for {app_name} {fixed_in_version}",
        "body": pr_body,
        "head": catalog_branch,
        "base": "main",
        "maintainer_can_modify": True,
    }
    with requests.Session() as session:
        session.headers.update({"Authorization": f"token {github_token()}"})
        result = session.post(
            f"https://api.github.com/repos/{repository}/pulls", json=pr_data
        )
        if result.status_code != 422:
            result.raise_for_status()
            return result.json()["html_url"]

        existing = session.get(
            f"https://api.github.com/repos/{repository}/pulls",
            params={"head": f"YunoHost:{catalog_branch}", "state": "open"},
        )
        existing.raise_for_status()
        pulls = existing.json()
        if not pulls:
            result.raise_for_status()
        return pulls[0]["html_url"]


def bump_revision(request: Request, pr_infos: dict) -> HTTPResponse:
    data = request.json
    repository = data["repository"]["full_name"]
    branch = pr_infos["head"]["ref"]

    if not repository.startswith("YunoHost-Apps/"):
        return response.empty()

    logging.info(f"Will bump revision on {repository} branch {branch}...")
    with tempfile.TemporaryDirectory() as folder_str:
        folder = Path(folder_str)
        repo = Repo.clone_from(
            f"https://{github_login()}:{github_token()}@github.com/{repository}",
            to_path=folder,
        )
        repo.git.checkout(branch)

        manifest_file = folder / "manifest.toml"
        manifest = tomlkit.load(manifest_file.open("r", encoding="utf-8"))
        version, revision = manifest["version"].split("~ynh")
        revision = str(int(revision) + 1)
        manifest["version"] = "~ynh".join([version, revision])
        tomlkit.dump(manifest, manifest_file.open("w", encoding="utf-8"))

        repo.git.add("manifest.toml")
        repo.index.commit(
            "Bump package revision",
            author=Actor("yunohost-bot", "yunohost@yunohost.org"),
        )

        generate_and_commit_readmes(repo)

        logging.debug(f"Pushing {repository}")
        repo.remote().push(quiet=False, all=True)
        return response.text("ok")


def add_changelog(request: Request, pr_infos: dict, changelog=None) -> HTTPResponse:
    data = request.json
    repository = data["repository"]["full_name"]
    branch = pr_infos["head"]["ref"]

    if not repository.startswith("YunoHost-Apps/"):
        return response.empty()

    logging.info(f"Will add changelog on {repository} branch {branch}...")
    with tempfile.TemporaryDirectory() as folder_str:
        folder = Path(folder_str)
        repo = Repo.clone_from(
            f"https://{github_login()}:{github_token()}@github.com/{repository}",
            to_path=folder,
        )
        repo.git.checkout(branch)

        def update_changelog(worktree: Path):
            manifest = tomlkit.load(
                (worktree / "manifest.toml").open("r", encoding="utf-8")
            )
            version = manifest["version"]
            file = worktree / "doc" / "PRE_UPGRADE.d" / f"{version}.md"
            message = f"{changelog}"
            if not append_pre_upgrade_message(file, message):
                return None, None

            return (
                file.relative_to(worktree),
                f"Add pre_upgrade message for {version}",
            )

        update_pr_branch(repo, repository, branch, update_changelog)
        return response.text("ok")


def reject_wishlist(request: Request, pr_infos: dict, reason=None) -> HTTPResponse:
    data = request.json
    repository = data["repository"]["full_name"]
    branch = pr_infos["head"]["ref"]
    pr_number = pr_infos["number"]

    if repository != "YunoHost/apps" or not branch.startswith("add-to-wishlist"):
        return response.empty()

    logging.info(
        f"Will put the suggested app in the rejected list on {repository} branch {branch}..."
    )
    with tempfile.TemporaryDirectory() as folder_str:
        folder = Path(folder_str)
        repo = Repo.clone_from(
            f"https://{github_login()}:{github_token()}@github.com/{repository}",
            to_path=folder,
        )
        repo.git.checkout(branch)

        rejectedlist_file = folder / "rejectedlist.toml"
        rejectedlist = tomlkit.load(rejectedlist_file.open("r", encoding="utf-8"))

        wishlist_file = folder / "wishlist.toml"
        wishlist = tomlkit.load(wishlist_file.open("r", encoding="utf-8"))

        suggestedapp_slug = branch.replace("add-to-wishlist-", "")
        suggestedapp = {suggestedapp_slug: wishlist[suggestedapp_slug]}
        suggestedapp[suggestedapp_slug]["rejection_pr"] = pr_infos["html_url"]
        suggestedapp[suggestedapp_slug]["reason"] = reason

        wishlist.pop(suggestedapp_slug)
        rejectedlist.update(suggestedapp)

        tomlkit.dump(rejectedlist, rejectedlist_file.open("w", encoding="utf-8"))
        tomlkit.dump(wishlist, wishlist_file.open("w", encoding="utf-8"))

        repo.git.add("rejectedlist.toml")
        repo.git.add("wishlist.toml")

        suggestedapp_name = suggestedapp[suggestedapp_slug]["name"]
        repo.index.commit(
            f"Reject {suggestedapp_name} from catalog",
            author=Actor("yunohost-bot", "yunohost@yunohost.org"),
        )

        logging.debug(f"Pushing {repository}")
        repo.remote().push(quiet=False, all=True, force=True)

        new_pr_title = {"title": f"Add {suggestedapp_name} to rejection list"}
        with requests.Session() as s:
            s.headers.update({"Authorization": f"token {github_token()}"})
            r = s.post(
                f"https://api.github.com/repos/{repository}/pulls/{pr_number}",
                json=new_pr_title,
            )
            if r.status_code != 200:
                logging.info(
                    f"PR #{pr_number} renaming failed with code {r.status_code}"
                )

        return response.text("ok")


def invite(request: Request, pr_infos: dict, invitee=None) -> HTTPResponse:
    data = request.json
    repository = data["repository"]["full_name"]
    branch = pr_infos["head"]["ref"]
    user = data["comment"]["user"]["login"]

    if (
        repository != "YunoHost/apps" and not repository.startswith("YunoHost-Apps/")
    ) or user is None:
        return response.empty()

    can_invite = False
    if data["comment"]["author_association"] == "OWNER":
        can_invite = True
        logging.info(
            f"User {user} is an owner of the YunoHost org and can thus invite people to the YunoHost-Apps org"
        )
    else:
        with requests.Session() as s:
            s.headers.update({"Authorization": f"token {github_token_membership()}"})
            r = s.get(
                f"https://api.github.com/orgs/YunoHost/teams/apps/memberships/{user}"
            )
            if r.status_code == 200:
                can_invite = True
                logging.info(
                    f"User {user} is in the Apps team and can invite people to the YunoHost-Apps org"
                )
            else:
                logging.info(
                    f"Checking for {user} belonging in the Apps team failed with code {r.status_code}"
                )

    if can_invite:
        with requests.Session() as s:
            invitee_id = s.get(f"https://api.github.com/users/{invitee}").json()["id"]
            s.headers.update(
                {
                    "Authorization": f"token {github_token_invitations()}",
                    "X-GitHub-Api-Version": "2022-11-28",
                    "Accept": "application/vnd.github+json",
                }
            )
            s.headers.update({"Authorization": f"token {github_token_invitations()}"})
            r = s.post(
                f"https://api.github.com/orgs/YunoHost-Apps/invitations",
                json={"invitee_id": invitee_id},
            )
            if r.status_code == 201:
                logging.info(
                    f"User {invitee} has been invited to the YunoHost-Apps org"
                )
                s.headers.update({"Authorization": f"token {github_token()}"})
                r = s.post(
                    data["issue"]["comments_url"],
                    json={
                        "body": f"@{invitee}, you have just been invited to the YunoHost-Apps organization.\nWe suggest that you transfer your repository in the org so that you can take advantage of the automated CI tests and other packagers' help:\n  1. check your notifications and accept the invitation.\n  2. transfer your repository to the YunoHost-Apps organization.\n  3. open a PR from the testing branch to the main branch of your repository\n  4. add your commits and open a pull request.\n  5. trigger the CI with `!testme` in a comment in that PR.\n\nDo not forget to update your repository URL in the catalog.\n\nYou can find more information on packaging in our [documentation](https://doc.yunohost.org/dev/packaging/)"
                    },
                )
            else:
                logging.info(
                    f"Inviting {invitee} (id: {invitee_id}) has failed with code {r.status_code}"
                )
            return response.empty(status=r.status_code)

    return response.empty()


def generate_and_commit_readmes(repo: Repo) -> bool:
    assert repo.working_tree_dir is not None
    generate_READMEs(Path(repo.working_tree_dir))

    for change in repo.index.diff(None):
        repo.git.add(change.b_path)

    diff_empty = len(repo.index.diff("HEAD")) == 0
    if diff_empty:
        return False

    repo.index.commit(
        "Auto-update READMEs", author=Actor("yunohost-bot", "yunohost@yunohost.org")
    )
    return True


def git_repo_rebase_testing_fast_forward(repo: Repo) -> bool:
    try:
        repo.git.checkout("testing")
    except GitCommandError:
        return False

    if "main" in repo.heads and repo.is_ancestor("testing", "main"):
        repo.git.merge("main", ff_only=True)
        return True
    elif "master" in repo.heads and repo.is_ancestor("testing", "master"):
        repo.git.merge("master", ff_only=True)
        return True

    return False


def main() -> None:
    parser = argparse.ArgumentParser()
    get_apps_repo.add_args(parser)
    parser.add_argument("-d", "--debug", action="store_true")
    parser.add_argument(
        "-u",
        "--unsafe",
        action="store_true",
        help="Disable Github signature checks on webhooks, for debug only.",
    )
    args = parser.parse_args()

    global APPS_REPO
    APPS_REPO = get_apps_repo.from_args(args)

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    global DEBUG, UNSAFE
    DEBUG = args.debug
    UNSAFE = args.unsafe

    APP.run(host="127.0.0.1", port=8123, debug=args.debug)


if __name__ == "__main__":
    main()
