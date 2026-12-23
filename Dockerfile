FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1
COPY exposure.py demo.py test_exposure.py machines.json advisories.json README.md ./
USER 65534:65534
CMD ["python", "exposure.py"]
