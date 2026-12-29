FROM python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    IMAGE_CANON_REQUIRE_NONROOT=1 \
    HOME=/tmp

WORKDIR /app
COPY requirements.txt ./
# Keep the Alpine security updates newer than the packages in the pinned base.
RUN apk add --no-cache "busybox=1.38.0-r13" "busybox-binsh=1.38.0-r13" \
        "ssl_client=1.38.0-r13" "sqlite-libs=3.54.1-r1" \
    && python -m pip install --require-hashes --only-binary=:all: -r requirements.txt \
    && python -m pip check \
    && addgroup -g 10001 app \
    && adduser -D -H -u 10001 -G app -s /sbin/nologin app

COPY LICENSE ./
COPY image_canon ./image_canon
USER 10001:10001

ENTRYPOINT ["python", "-m", "image_canon"]
CMD ["sync"]

FROM runtime AS test
USER root
COPY requirements-test.txt ./
RUN python -m pip install --require-hashes --only-binary=:all: -r requirements-test.txt \
    && python -m pip check
COPY tests ./tests
USER 10001:10001
ENTRYPOINT ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]
