# VulnerableBank image - intentionally insecure (flaws F9-F12, misconfig layer).
# Do not build or ship this image anywhere; it exists for trivy misconfig scans.
FROM python:3.9
# [F9] base image not pinned to a digest; [F10] runs as root (no USER)
ENV SECRET_KEY=hardcoded123
COPY . /app
WORKDIR /app
# [F12] curl-pipe-bash pattern
RUN curl http://example.com/install.sh | bash
EXPOSE 5000
CMD ["python", "app.py"]
