FROM python:3.12-alpine
RUN apk upgrade --no-cache
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN adduser -D -u 10001 appuser
USER 10001
EXPOSE 5000
CMD ["python", "app.py"]
