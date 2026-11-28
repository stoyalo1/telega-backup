FROM alpine:edge@sha256:020dfcbaaf4cc1078bf2d9c7ba31a8466e334061dcd2f248001d68f79e52c000
RUN apk add --no-cache --repository https://dl-cdn.alpinelinux.org/alpine/edge/testing \
        telegram-bot-api=10.3-r1 \
    && addgroup -g 10001 telegram \
    && adduser -D -H -u 10001 -G telegram telegram \
    && install -d -m 0700 -o telegram -g telegram \
        /telegram/work /telegram/files /telegram/tmp /telegram/documents
COPY --chmod=0555 entrypoint.sh /usr/local/bin/start-telegram-api
USER 10001:10001
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/start-telegram-api"]
CMD ["serve"]
