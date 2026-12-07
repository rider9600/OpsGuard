FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml LICENSE ./
COPY src/ ./src/
RUN python -m pip install --no-cache-dir .
COPY lab/app.py lab/demo.py ./lab/
USER 65532:65532
CMD ["python", "lab/app.py", "--container"]
