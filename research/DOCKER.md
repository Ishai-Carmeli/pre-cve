# Working in a container (Windows 10/11, PowerShell)

The container holds Python 3.13, git and the pinned packages from `research/code/requirements-lock.txt`.
Your files stay on your computer; the container only runs them.

## Setup (once)

1. Install Docker Desktop with the WSL2 backend (the only option on Windows Home), then start it.
2. Open PowerShell in the repository root (the folder that contains `docker-compose.yml`) and build the image:

```powershell
cd "<path to the repository>"
docker compose build
```

3. Check the container:

```powershell
docker compose run --rm research python --version
docker compose run --rm research python -c "import sklearn; print(sklearn.__version__)"
docker compose run --rm research git status --short
docker compose run --rm research python run_osv_pipeline.py --help
```

Expected: Python 3.13, scikit-learn 1.9.1, the same `git status` as on Windows, and the help text.

## Everyday use

Docker Desktop must be running. Run all commands from the repository root.

Open a shell in the container (type `exit` to leave; the container is then removed):

```powershell
docker compose run --rm research bash
```

You start in `/workspace/research/code`. Run things as described in `research/README.md`; the packages are already
installed.

Run one command without opening a shell:

```powershell
docker compose run --rm research python run_osv_pipeline.py --help
```

A small trial run of the pipeline (it downloads data and takes a while):

```powershell
docker compose run --rm research python run_osv_pipeline.py --max-repos 10 --workdir ../trial_run
```

The trial writes to `research/trial_run/`, so it doesn't replace the model and logs in `research/osv_run/`, the default
folder. Both folders are on your computer, so they survive after the container is removed.

### Keeping one container running

Useful if you want several terminals in the same container:

```powershell
docker compose up -d
docker compose exec research bash
```

## Stop and clean up

Stop and remove the running container and its network (this also stops the VS Code dev container):

```powershell
docker compose down
```

Also delete the image, to free about 900 MB (the next use builds it again):

```powershell
docker compose down --rmi all
```

Neither command deletes your code, `research/osv_run/` or your Claude Code login and conversations, which are in the
Docker volume `claude-config`. Adding `-v` to `docker compose down` does delete that volume.

## VS Code

1. Install the "Dev Containers" extension (`ms-vscode-remote.remote-containers`):

```powershell
code --install-extension ms-vscode-remote.remote-containers
```

2. Open the repository root:

```powershell
cd "<path to the repository>"
code .
```

3. Press `F1` and choose **Dev Containers: Reopen in Container**.

The editor and terminal then run inside the container. The window opens at `/workspace`, so run
`cd research/code` before running the scripts. To go back, press `F1` and choose **Dev Containers: Reopen Folder Locally**.

## Notes

- Rebuild (`docker compose build`) after changing `requirements-lock.txt` or `research/Dockerfile`.
  In VS Code, use **Dev Containers: Rebuild Container**.
- The image has no virtual environment, because the container itself is the isolated environment.
- Git line endings: Windows checks files out with CRLF. Inside the container, `core.autocrlf=input` is set for
  `/workspace` only, so git does not report every file as modified.
- `docker compose run` has no git name or email. Commit and push from Windows or from the VS Code dev container.
- Temporary clones made while building the dataset stay inside the container (`/tmp`). With `run --rm` they are
  deleted together with the container.
- If a long step is killed (exit code 137 or -9), the container probably ran out of memory. Raise the limit in
  `%UserProfile%\.wslconfig` (section `[wsl2]`, for example `memory=8GB`), then run `wsl --shutdown` and
  restart Docker Desktop. `wsl --shutdown` stops everything running in WSL.
