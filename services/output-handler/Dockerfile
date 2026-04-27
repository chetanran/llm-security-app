FROM python:3.12-slim AS base

RUN addgroup --system app && adduser --system --ingroup app app

WORKDIR /app

COPY services/output-handler/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY shared/ ./shared/
COPY services/output-handler/main.py ./main.py

RUN chown -R app:app /app
USER app

EXPOSE 8003

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8003"]
