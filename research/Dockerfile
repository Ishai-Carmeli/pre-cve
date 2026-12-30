# Development image for the PreCVE research code (dataset building and model training).
# The project itself is NOT copied in: docker-compose mounts it at /workspace, so edits on the host show up instantly.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# git is needed by build_dataset_osv.py (it clones repositories); ca-certificates for HTTPS.
# Windows checks files out with CRLF line endings. Without core.autocrlf, git in the container would show every file
# as modified. The setting applies only to the mounted repository, not to the repositories the scripts clone.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && git config --system --add safe.directory '*' \
    && printf '[core]\n\tautocrlf = input\n' > /etc/gitconfig-workspace \
    && git config --system 'includeIf.gitdir:/workspace/.git.path' /etc/gitconfig-workspace

COPY research/code/requirements-lock.txt /tmp/requirements-lock.txt
RUN python -m pip install -r /tmp/requirements-lock.txt \
    && rm /tmp/requirements-lock.txt

WORKDIR /workspace/research/code
CMD ["bash"]
