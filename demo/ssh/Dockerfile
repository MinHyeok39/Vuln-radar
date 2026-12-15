# 시연용 OpenSSH 9.3p1: 업스트림 portable 소스를 sha256으로 검증해 빌드한다.
# 배포판 패키지(예: Debian openssh-server)는 보안 수정을 버전을 올리지 않고 백포트하고 배너에 배포판 접미사를 붙여서,
# 배너 버전과 실제 패치 수준이 다를 수 있다. 업스트림 빌드는 배너("SSH-2.0-OpenSSH_9.3")가 실제 코드와 같다.
# 업스트림 배너에는 이식판 번호(p1)가 없다(`ssh -V`에만 나온다). 자동 확인은 선언값 9.3p1이 배너 9.3과 맞으면 선언값으로 비교한다.
# 체크섬: https://www.openssh.com/txt/release-9.3 의 SHA256(base64 6bq6dwGnalHz2Fpiw4OjydzZf6kAuFm8fbEUwYaK+Kg=)을 16진수로 바꾼 값.
ARG BASE=debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

FROM ${BASE} AS build
ARG OPENSSH_VERSION=9.3p1
ARG OPENSSH_SHA256=e9baba7701a76a51f3d85a62c383a3c9dcd97fa900b859bc7db114c1868af8a8
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl gcc make libc6-dev zlib1g-dev libssl-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSL --proto '=https' --tlsv1.2 -o openssh.tar.gz \
      "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-${OPENSSH_VERSION}.tar.gz" \
 && echo "${OPENSSH_SHA256}  openssh.tar.gz" | sha256sum -c - \
 && tar -xzf openssh.tar.gz --strip-components=1 \
 && ./configure --prefix=/usr/local --sysconfdir=/etc/ssh --with-privsep-path=/var/empty --without-pam \
 && make -j"$(nproc)" \
 && make install-nokeys DESTDIR=/out

FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends libssl3 zlib1g \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --no-create-home --home-dir /var/empty --shell /usr/sbin/nologin sshd \
 && mkdir -p /var/empty && chmod 755 /var/empty
COPY --from=build /out/ /
COPY sshd_config /etc/ssh/sshd_config
EXPOSE 22
# 호스트 키는 컨테이너를 만들 때마다 새로 만든다(이미지에 넣지 않는다).
CMD ["/bin/sh", "-c", "/usr/local/bin/ssh-keygen -A >/dev/null && exec /usr/local/sbin/sshd -D -e"]
