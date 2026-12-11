FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --system --uid 10001 labapp && mkdir -p /data /srv/app && chown labapp /data
WORKDIR /srv/app
COPY main.py ./main.py
USER labapp
EXPOSE 8000
CMD ["python3", "main.py"]
