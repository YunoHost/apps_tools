#!/usr/bin/env python3

import argparse
from pathlib import Path

import tomlkit

from appslib import get_apps_repo


def move_to_graveyard(apps_dir: Path, app: str) -> None:
    apps_path = apps_dir / "apps.toml"
    graveyard_path = apps_dir / "graveyard.toml"
    apps = tomlkit.parse(apps_path.read_text(encoding="utf-8"))
    graveyard = tomlkit.parse(graveyard_path.read_text(encoding="utf-8"))

    if app not in apps:
        raise ValueError(f"{app} is not in apps.toml")
    if app in graveyard:
        raise ValueError(f"{app} is already in graveyard.toml")

    entry = apps.pop(app)
    for key in ("branch", "level", "revision", "state"):
        entry.pop(key, None)

    fields = sorted(entry.items())
    entry.clear()
    for key, value in fields:
        entry[key] = value

    graveyard[app] = entry
    entries = sorted(graveyard.items())
    graveyard.clear()
    for key, value in entries:
        graveyard[key] = value

    graveyard_path.write_text(tomlkit.dumps(graveyard), encoding="utf-8")
    apps_path.write_text(tomlkit.dumps(apps), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Move an app from the catalog to the graveyard.")
    parser.add_argument("app", help="App ID to move")
    get_apps_repo.add_args(parser, allow_temp=False)
    args = parser.parse_args()

    try:
        move_to_graveyard(get_apps_repo.from_args(args), args.app)
    except ValueError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
