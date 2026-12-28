FROM node:22-bookworm-slim AS ui
WORKDIR /ui
COPY web/ .
RUN npm ci && npm run build
FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 SF_DB=/state/events.sqlite
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --create-home forge && mkdir /state && chown forge /state
COPY src/ src/
COPY data/*_traffic.csv data/
COPY --from=ui /ui/dist web/dist
USER forge
EXPOSE 8000
CMD ["python","-m","uvicorn","src.api:app","--host","0.0.0.0","--port","8000","--no-proxy-headers"]
