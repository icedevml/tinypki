FROM python:3.15.3-alpine3.25
RUN apk add build-base libpq libpq-dev
ENV PYTHONUNBUFFERED=1

WORKDIR /webapp
COPY ./pyproject.toml /webapp/pyproject.toml

RUN pip install /webapp
COPY ./ /webapp

CMD [ "/webapp/entrypoint.sh" ]
