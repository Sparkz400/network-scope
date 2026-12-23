FROM python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b
COPY simulators.py /simulators.py
EXPOSE 21 22 23 80 8080 502 1883 1911 6379 44818 47808/udp 161/udp 9600/udp 3671/udp
USER nobody
ENTRYPOINT ["python", "/simulators.py", "--bind", "0.0.0.0", "--offset", "0"]
