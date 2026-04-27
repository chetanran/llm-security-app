FROM python:3.12-slim AS base

RUN addgroup --system app && adduser --system --ingroup app app

WORKDIR /app

# Install dependencies before copying code (layer cache efficiency)
COPY services/prompt-injection/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

# Copy shared package and service code
COPY shared/ ./shared/
COPY services/prompt-injection/main.py ./main.py

RUN chown -R app:app /app
USER app

EXPOSE 8001

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8001"]
