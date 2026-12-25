FROM python:3.12-alpine3.25@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc

WORKDIR /app
COPY requirements.txt requirements.lock ./

# Hash-locked install. pip checks the result and then removes itself: nothing runs pip later,
# and its vendored packages are findings of their own in image scans.
RUN apk upgrade --no-cache \
    && pip install --no-cache-dir --require-hashes --requirement requirements.lock \
    && python -m pip check \
    && python -m pip uninstall --yes pip \
    && ! python -c 'import pip' 2>/dev/null \
    && addgroup -g 1000 app && adduser -D -H -u 1000 -G app app

COPY server.py prom_client.py workload_resources.py ./

# The server has no caller authentication. In a container it must listen on all interfaces, so
# publish the port on 127.0.0.1 only, or restrict it with a NetworkPolicy.
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 MCP_HOST=0.0.0.0
USER 1000:1000
EXPOSE 8080
CMD ["python", "server.py"]
