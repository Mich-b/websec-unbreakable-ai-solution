# syntax=docker/dockerfile:1
# Build context: repository root (needs openfga/model.json).
FROM mcr.microsoft.com/dotnet/sdk:11.0@sha256:6a14ece77c00a311b43289dd63ba7ae5aec70242374648fb9c32e629a1434f7d AS build
WORKDIR /src
COPY api/Unbreakable.Api.csproj api/packages.lock.json api/
RUN dotnet restore api/Unbreakable.Api.csproj --locked-mode
COPY api/ api/
RUN dotnet publish api/Unbreakable.Api.csproj -c Release -o /out --no-restore /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0@sha256:db6fcdd710c211641d62440426fc18c60a374901a3d50a9861efb033d09dfd5c AS runtime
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
