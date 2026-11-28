FROM alpine:edge@sha256:020dfcbaaf4cc1078bf2d9c7ba31a8466e334061dcd2f248001d68f79e52c000
RUN apk add --no-cache --repository https://dl-cdn.alpinelinux.org/alpine/edge/testing \
        telegram-tdlib=1.8.67-r0 python3 age minisign zstd tar \
    && addgroup -g 10001 telegram \
    && adduser -D -H -u 10001 -G telegram telegram \
    && install -d -m 0700 -o telegram -g telegram \
        /staging /data /verify-state /verify-files /config
COPY src/telega_backup/ /opt/telega-backup/telega_backup/
ENV PYTHONPATH=/opt/telega-backup PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
WORKDIR /data
STOPSIGNAL SIGTERM
ENTRYPOINT ["python3", "-m", "telega_backup"]
CMD ["--check"]
