# syntax=docker/dockerfile:1
# Build context: repository root (needs openfga/model.json).
FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:90e7fd8e883c907d946b623372587fbca8c4f89e10823881f38409610c907fde AS build
WORKDIR /src
COPY api/Unbreakable.Api.csproj api/packages.lock.json api/
RUN dotnet restore api/Unbreakable.Api.csproj --locked-mode
COPY api/ api/
RUN dotnet publish api/Unbreakable.Api.csproj -c Release -o /out --no-restore /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:11.0@sha256:ec42ae2b180bd5ac1bb71d9aa746edacde13428a75ebc4d859917742a63edc30 AS runtime
WORKDIR /app
COPY --from=build /out .
COPY openfga/model.json /app/openfga/model.json
# Shared volume for the OpenFGA store/model id (written by fga-init, read-only for the API).
RUN mkdir -p /run/fga && chown $APP_UID /run/fga
ENV ASPNETCORE_HTTP_PORTS=8080 \
    DOTNET_EnableDiagnostics=0
# Non-root user shipped with the official image.
USER $APP_UID
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --retries=5 CMD ["dotnet", "Unbreakable.Api.dll", "--healthcheck"]
ENTRYPOINT ["dotnet", "Unbreakable.Api.dll"]
