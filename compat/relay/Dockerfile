# The compat matrix relay (compat/udprelay.py): alpine + python3, about 50 MB.
FROM alpine:3.22
RUN apk add --no-cache python3
COPY udprelay.py /udprelay.py
CMD ["python3", "-u", "/udprelay.py"]
