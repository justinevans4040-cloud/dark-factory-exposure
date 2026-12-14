FROM python:3.12-alpine
WORKDIR /app
COPY app.py ./
ENV PORT=8080
ENV DATA_DIR=/data
RUN mkdir -p /data
VOLUME ["/data"]
EXPOSE 8080
CMD ["python", "-u", "app.py"]
