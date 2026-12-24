FROM python:3.12-slim
RUN pip install --no-cache-dir kafka-python==2.2.15
COPY producer.py /producer.py
CMD ["python", "-u", "/producer.py"]
