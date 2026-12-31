# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Image build only; admitted hosted or local Linux execution is recorded by build.py.
ARG BASE_IMAGE
FROM ${BASE_IMAGE} AS runtime-base
ENV DEBIAN_FRONTEND=noninteractive
COPY apt-evidence.py /build/apt-evidence.py
# Current signed Ubuntu archive is resolved once, shared by both stages. The
# authenticated metadata and exact selected package/deb hashes travel with output.
# This is an acquisition build, not a claim of bit-reproducible APT resolution.
RUN rm -f /etc/apt/apt.conf.d/docker-clean && \
    apt-get update && apt-get -y --no-install-recommends upgrade && \
    apt-get install -y --no-install-recommends openjdk-17-jre-headless python3 \
      libcairo2 libjpeg-turbo8 libpng16-16t64 libuuid1 libssl3t64 libwebp7 \
      libasound2t64 libsystemd0 libcups2t64 libfuse3-3 libgssapi-krb5-2 libgsm1 \
      libicu74 libjson-c5 libkrb5-3 libopus0 libpam0g libpcsclite1 libpulse0 \
      libusb-1.0-0 libx11-6 libxkbfile1 liburiparser1 fonts-dejavu-core ca-certificates \
      ghostscript && \
    python3 /build/apt-evidence.py /usr/share/hyperwatch-build/runtime

FROM runtime-base AS compile
RUN apt-get install -y --no-install-recommends build-essential cmake pkg-config \
      libcairo2-dev libjpeg-turbo8-dev libpng-dev uuid-dev libssl-dev \
      libwebp-dev libasound2-dev libcups2-dev libfuse3-dev libgsm1-dev libicu-dev \
      libjson-c-dev libkrb5-dev libopus-dev libpam0g-dev libpcsclite-dev libpulse-dev \
      libsystemd-dev libusb-1.0-0-dev libx11-dev libxkbfile-dev liburiparser-dev \
      libtool-bin patch openjdk-17-jdk-headless && \
    python3 /build/apt-evidence.py /build/builder-evidence
COPY freerdp-3.35.1.tar.gz /build/
RUN tar -xzf /build/freerdp-3.35.1.tar.gz -C /build && \
    cmake -S /build/freerdp-3.35.1 -B /build/freerdp-build \
      -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/hyperwatch-gateway/freerdp \
      -DCMAKE_INSTALL_LIBDIR=lib -DBUILD_TESTING=OFF -DWITH_MANPAGES=OFF \
      -DWITH_CLIENT=ON -DWITH_CLIENT_COMMON=ON -DWITH_CLIENT_CHANNELS=ON \
      -DWITH_X11=OFF -DWITH_WAYLAND=OFF -DWITH_CLIENT_SDL=OFF \
      -DWITH_SERVER=OFF -DWITH_PROXY=OFF -DWITH_SHADOW=OFF \
      -DWITH_FFMPEG=OFF -DWITH_DSP_FFMPEG=OFF -DWITH_VIDEO_FFMPEG=OFF -DWITH_SWSCALE=OFF \
      -DWITH_OPENSSL=ON -DWITH_KRB5=ON -DWITH_JPEG=ON -DWITH_CUPS=ON \
      -DWITH_ALSA=ON -DWITH_PULSE=ON -DWITH_GSM=ON -DWITH_OPUS=ON -DWITH_PCSC=ON \
      > /build/freerdp-configure.log && \
    cmake --build /build/freerdp-build --parallel 2 && cmake --install /build/freerdp-build && \
    printf '%s\n' /opt/hyperwatch-gateway/freerdp/lib > /etc/ld.so.conf.d/hyperwatch-freerdp.conf && ldconfig && \
    install -d /build/freerdp-runtime/lib /build/freerdp-notices && \
    cp -a /opt/hyperwatch-gateway/freerdp/lib/*.so* /build/freerdp-runtime/lib/ && \
    if [ -d /opt/hyperwatch-gateway/freerdp/lib/freerdp3 ]; then \
      cp -a /opt/hyperwatch-gateway/freerdp/lib/freerdp3 /build/freerdp-runtime/lib/; fi && \
    cp /build/freerdp-3.35.1/LICENSE /build/freerdp-notices/ && \
    for notice in /build/freerdp-3.35.1/NOTICE*; do \
      if [ -f "$notice" ]; then cp "$notice" /build/freerdp-notices/; fi; done
COPY guacamole-server-1.6.0.tar.gz apache-tomcat-9.0.125.tar.gz /build/
COPY tls /build/tls/
COPY rdp-compat.patch transfer-limits.patch clipboard-reports.patch /build/
COPY compile-tls.py compile-smoke-probe.py upstream-lock.json /build/
COPY tls-smoke /build/tls-smoke/
COPY transfer-smoke /build/transfer-smoke/
COPY guacamole-1.6.0.war /build/
RUN cd /build && tar -xzf guacamole-server-1.6.0.tar.gz && \
    cd guacamole-server-1.6.0 && \
    patch --batch --forward --fuzz=0 -p1 < /build/tls/hyperwatch-guacd-mutual-tls.patch > /build/guacd-tls-patch.log && \
    ! grep -Ei "offset|fuzz|FAILED" /build/guacd-tls-patch.log && \
    patch --batch --forward --fuzz=0 -p1 < /build/rdp-compat.patch > /build/rdp-compat-patch.log && \
    ! grep -Ei "offset|fuzz|FAILED" /build/rdp-compat-patch.log && \
    patch --batch --forward --fuzz=0 -p1 < /build/transfer-limits.patch > /build/transfer-limits-patch.log && \
    ! grep -Ei "offset|fuzz|FAILED" /build/transfer-limits-patch.log && \
    patch --batch --forward --fuzz=0 -p1 < /build/clipboard-reports.patch > /build/clipboard-reports-patch.log && \
    ! grep -Ei "offset|fuzz|FAILED" /build/clipboard-reports-patch.log && \
    PKG_CONFIG_PATH=/opt/hyperwatch-gateway/freerdp/lib/pkgconfig \
    ./configure --prefix=/opt/hyperwatch-gateway/guacamole \
      CPPFLAGS=-Wno-error=deprecated-declarations \
      --with-rdp --without-vnc --without-ssh --without-telnet --without-terminal \
      --disable-kubernetes --disable-guacenc --disable-guaclog > /build/configure.log && \
    grep -Eq 'RDP[ .]+yes' /build/configure.log && \
    make -j2 && make install && \
    test -f /opt/hyperwatch-gateway/guacamole/lib/libguac-client-rdp.so && \
    grep -q user.hyperwatch.reserved /opt/hyperwatch-gateway/guacamole/lib/libguac-client-rdp.so && \
    grep -q application/vnd.hyperwatch.clipboard /opt/hyperwatch-gateway/guacamole/lib/libguac-client-rdp.so && \
    # The storage limits run against a real folder here, with small numbers and
    # for printing also with those of the gateway. The clipboard runs against a
    # simulated RDP server and browser.
    sh /build/transfer-smoke/run.sh > /build/transfer-limits-test.log 2>&1 || { cat /build/transfer-limits-test.log; exit 1; } && \
    # guacd installs its FreeRDP channel plugins (device redirection, audio
    # output and microphone input) into FreeRDP's addin directory. That directory
    # only exists after this step, so copy it into the runtime tree here.
    test -f /opt/hyperwatch-gateway/freerdp/lib/freerdp3/libguac-common-svc-client.so && \
    test -f /opt/hyperwatch-gateway/freerdp/lib/freerdp3/libguacai-client.so && \
    rm -rf /build/freerdp-runtime/lib/freerdp3 && \
    cp -a /opt/hyperwatch-gateway/freerdp/lib/freerdp3 /build/freerdp-runtime/lib/ && \
    python3 /build/compile-tls.py && \
    python3 /build/compile-smoke-probe.py

FROM scratch AS smoke-artifact
COPY --from=compile /build/tls-smoke-output/tls-smoke-probe.jar /tls-smoke-probe.jar
COPY --from=compile /build/tls-smoke-output/TLS-SMOKE-PROBE.json /TLS-SMOKE-PROBE.json

FROM runtime-base AS rootfs
COPY --from=compile /opt/hyperwatch-gateway/guacamole /opt/hyperwatch-gateway/guacamole
COPY --from=compile /build/freerdp-runtime /opt/hyperwatch-gateway/freerdp
COPY --from=compile /etc/ld.so.conf.d/hyperwatch-freerdp.conf /etc/ld.so.conf.d/hyperwatch-freerdp.conf
COPY --from=compile /build/freerdp-notices /usr/share/doc/hyperwatch-freerdp
COPY --from=compile /build/freerdp-configure.log /build/freerdp-build/CMakeCache.txt /usr/share/hyperwatch-build/freerdp/
COPY --from=compile /build/builder-evidence /usr/share/hyperwatch-build/builder
COPY --from=compile /build/configure.log /usr/share/hyperwatch-build/configure.log
COPY --from=compile /build/rdp-compat.patch /build/rdp-compat-patch.log /usr/share/hyperwatch-build/rdp/
COPY --from=compile /build/transfer-limits.patch /build/transfer-limits-patch.log /build/transfer-limits-test.log /usr/share/hyperwatch-build/rdp/
COPY --from=compile /build/clipboard-reports.patch /build/clipboard-reports-patch.log /usr/share/hyperwatch-build/rdp/
COPY --from=compile /build/guacd-tls-patch.log /usr/share/hyperwatch-build/guacd-tls-patch.log
COPY --from=compile /build/tls-output/TLS-COMPILATION.json /usr/share/hyperwatch-build/tls/TLS-COMPILATION.json
COPY --from=compile /build/tls /usr/share/hyperwatch-build/tls/source
COPY --from=compile /opt/hyperwatch-gateway/gateway-initialize-tls /opt/hyperwatch-gateway/gateway-initialize-tls
COPY --from=compile /build/tls-output/hyperwatch-bootstrap.jar /build/hyperwatch-bootstrap.jar
COPY --from=compile /build/tls-output/hyperwatch-admission.jar /build/hyperwatch-admission.jar
COPY --from=compile /build/guacamole-server-1.6.0/LICENSE /usr/share/hyperwatch-build/guacd-LICENSE
COPY --from=compile /build/guacamole-server-1.6.0/NOTICE /usr/share/hyperwatch-build/guacd-NOTICE
COPY apache-tomcat-9.0.125.tar.gz guacamole-1.6.0.war guacamole-auth-json-1.6.0.tar.gz /build/
COPY jackson-annotations-2.22.jar jackson-core-2.22.3.jar jackson-databind-2.22.3.jar \
    jackson-module-jaxb-annotations-2.22.3.jar logback-classic-1.3.16.jar logback-core-1.3.16.jar /build/
COPY gateway-supervisor.py /opt/hyperwatch-gateway/gateway-supervisor.py
COPY assemble.py /build/assemble.py
RUN python3 /build/assemble.py && ldconfig && \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /build && \
    rm -f /etc/machine-id /var/lib/dbus/machine-id /var/log/*log && \
    find / -xdev \( -type f -o -type d \) -perm /6000 -exec chmod a-s {} + && \
    test ! -e /etc/hyperwatch-gateway/installation.json && \
    test ! -e /etc/hyperwatch-gateway/tls
USER 10001:10001
WORKDIR /
ENTRYPOINT ["/usr/bin/python3", "-I", "-B", "/opt/hyperwatch-gateway/gateway-supervisor.py"]
