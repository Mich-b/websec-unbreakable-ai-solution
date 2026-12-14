using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using OpenFga.Sdk.Client;
using OpenFga.Sdk.Client.Model;
using OpenFga.Sdk.Configuration;
using OpenFga.Sdk.Model;

namespace Unbreakable.Api.Authz;

/// <summary>
/// One-shot job (run as its own container, `--bootstrap-fga`): creates the OpenFGA store and writes the
/// authorization model from openfga/model.json. Store and model id are written to a shared volume that the
/// API mounts read-only. Idempotent: an unchanged model is not written again.
/// The running API never writes models; it only reads decisions and writes relationship tuples.
/// </summary>
public static class FgaBootstrap
{
    private const string StoreName = "unbreakable";

    public static async Task<int> RunAsync(IConfiguration cfg)
    {
        var apiUrl = cfg["Fga:ApiUrl"] ?? throw new InvalidOperationException("Fga:ApiUrl missing");
        var token = cfg["Fga:ApiToken"] ?? throw new InvalidOperationException("Fga:ApiToken missing");
        var modelPath = cfg["Fga:ModelFile"] ?? "/app/openfga/model.json";
        var outFile = cfg["Fga:ConfigFile"] ?? "/run/fga/fga.json";

        var modelJson = await File.ReadAllTextAsync(modelPath);
        var modelSha = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(modelJson)));

        var config = new ClientConfiguration
        {
            ApiUrl = apiUrl,
            Credentials = new Credentials { Method = CredentialsMethod.ApiToken, Config = new CredentialsConfig { ApiToken = token } },
        };
        using var client = new OpenFgaClient(config);

        // Wait for OpenFGA to accept requests.
        ListStoresResponse? stores = null;
        for (var attempt = 1; stores is null; attempt++)
        {
            try { stores = await client.ListStores(new ClientListStoresRequest(), null); }
            catch (Exception ex) when (attempt < 30)
            {
                Console.WriteLine($"OpenFGA not ready ({ex.GetType().Name}), retry {attempt}/30");
                await Task.Delay(TimeSpan.FromSeconds(2));
            }
        }

        var storeId = stores.Stores.FirstOrDefault(s => s.Name == StoreName)?.Id;
        if (storeId is null)
        {
            storeId = (await client.CreateStore(new ClientCreateStoreRequest { Name = StoreName })).Id;
            Console.WriteLine($"Created OpenFGA store {storeId}");
        }

        if (File.Exists(outFile))
        {
            using var existing = JsonDocument.Parse(await File.ReadAllTextAsync(outFile));
            if (existing.RootElement.GetProperty("storeId").GetString() == storeId &&
                existing.RootElement.GetProperty("modelSha256").GetString() == modelSha)
            {
                Console.WriteLine("Authorization model unchanged; nothing to do.");
                return 0;
            }
        }

        client.StoreId = storeId;
        var request = JsonSerializer.Deserialize<ClientWriteAuthorizationModelRequest>(modelJson)
                      ?? throw new InvalidOperationException("Invalid model file");
        var written = await client.WriteAuthorizationModel(request);
        Console.WriteLine($"Wrote authorization model {written.AuthorizationModelId}");

        var output = JsonSerializer.Serialize(new { storeId, modelId = written.AuthorizationModelId, modelSha256 = modelSha });
        await File.WriteAllTextAsync(outFile, output);
        return 0;
    }
}
