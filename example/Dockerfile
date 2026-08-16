# Example Dockerfile with deliberate best-practice issues, used to exercise
# oci-scan's Dockerfile linter (unpinned base image + no USER directive).
FROM alpine
RUN apk add --no-cache curl sudo
COPY . /app
WORKDIR /app
CMD ["sh"]
