FROM python:3.12-slim

LABEL org.opencontainers.image.source="https://github.com/pjrpjr/fork-any-industry"
LABEL org.opencontainers.image.description="Zero-dependency clean-room OpenAPI/Swagger/GraphQL compiler, active Mealy L* learner, bidirectional migrator, and TCO collapse MCP server."
LABEL org.opencontainers.image.licenses="MIT"
LABEL io.modelcontextprotocol.server.name="io.github.pjrpjr/fork-any-industry"

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY data ./data
RUN python3 -m pip install --no-cache-dir --no-deps .

ENTRYPOINT ["fork-any-industry-mcp"]
