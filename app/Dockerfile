# Istege baglidir: lab tetbiqlerini konteynerde ishletmek ucun.
FROM python:3.11-slim
WORKDIR /lab
COPY requirements.txt .
RUN pip install --no-cache-dir Flask==3.1.3 Werkzeug==3.1.9
COPY intern_portal_insecure.py intern_portal_hardened.py ./
ENV LAB_CONTAINER=1
USER nobody
CMD ["python", "intern_portal_hardened.py"]
