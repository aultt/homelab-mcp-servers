# Debian slim, not Alpine like the other servers: temporalio ships no musl wheels.
FROM python:3.12.16-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

WORKDIR /app
COPY requirements.txt requirements.lock ./

# Hash-locked install. pip checks the result and then removes itself: nothing runs pip later,
# and its vendored packages are findings of their own in image scans.
#
# temporalio's wheel also ships the sources of its Rust core. Nothing imports them, and image
# scanners read the Cargo.lock in them as installed crates. The `test -f` fails the build if the
# compiled bridge moves, so the rm cannot silently stop working.
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir --require-hashes --requirement requirements.lock \
    && python -m pip check \
    && tb="$(python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')/temporalio/bridge" \
    && test -f "$tb/temporal_sdk_bridge.abi3.so" \
    && rm -rf "$tb/sdk-core" "$tb/src" "$tb/Cargo.toml" "$tb/Cargo.lock" \
    && python -m pip uninstall --yes pip \
    && ! python -c 'import pip' 2>/dev/null \
    && groupadd --gid 1000 app && useradd --uid 1000 --gid 1000 --no-create-home app

COPY server.py temporal_reads.py ./

# The server has no caller authentication. In a container it must listen on all interfaces, so
# publish the port on 127.0.0.1 only, or restrict it with a NetworkPolicy.
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 MCP_HOST=0.0.0.0
USER 1000:1000
EXPOSE 8080
CMD ["python", "server.py"]
