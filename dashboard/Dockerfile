# Attack Flow Builder (MITRE Center for Threat-Informed Defense, Apache-2.0), built from a pinned commit and served by the
# dashboard at /afb/ so report attack flows open in it from this origin (nothing leaves the network).
# VITE_API_BASE_URL: the builder's optional AI-extraction API - pointed at a path that does not exist here (feature off).
FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 AS afb
# upstream source at a pinned commit, integrity-checked (sha256 of the GitHub archive); bump both together
ADD --checksum=sha256:a3a698364bf01e7421893e022295bc9f56e4c7322918f783a4bde1e1eab2b06d \
    https://github.com/center-for-threat-informed-defense/attack-flow/archive/5f904bb759786d57268e0517a360add8a8c50243.tar.gz /tmp/afb.tgz
WORKDIR /src
RUN tar -xzf /tmp/afb.tgz --strip-components=1 && rm /tmp/afb.tgz
WORKDIR /src/src/attack_flow_builder
# afb/package*.json: upstream's, with the vulnerable dependencies fixed (npm audit fix + vue 3.5.47 + overrides); the audit
# gate below fails the build if any dependency of the builder has a known vulnerability (Syn ships nothing with one)
COPY afb/package.json afb/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund \
 && npm audit --audit-level=low \
 && AFB_BASE_URL=/afb/ VITE_API_BASE_URL=/afb/api/v1 npx vite build \
 && rm -f dist/assets/*.map

FROM python:3.12-alpine
WORKDIR /app
# changes daily (deploy.sh passes the date) so a routine deploy re-runs apk upgrade instead of reusing a stale cached layer
ARG APK_REFRESH=0
# apk upgrade: pick up Alpine security fixes (e.g. zlib) at every rebuild; pip is only needed at build time - remove it
RUN echo "apk refresh $APK_REFRESH" && apk upgrade --no-cache && pip install --no-cache-dir --upgrade "certifi>=2026.10.18" pywebpush==2.* \
 && pip uninstall -y pip && rm -rf /root/.cache /usr/local/lib/python3.12/ensurepip
COPY --from=afb /src/src/attack_flow_builder/dist/ /app/afb/
COPY app/ /app/
USER 1000:1000
EXPOSE 8443
HEALTHCHECK --interval=60s --timeout=5s CMD ["python", "-c", "import ssl,urllib.request;urllib.request.urlopen('https://127.0.0.1:8443/healthz',context=ssl._create_unverified_context())"]
CMD ["python", "-u", "/app/server.py"]
