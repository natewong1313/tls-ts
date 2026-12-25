import { CloudflareClient, CloudflareDecisionModel } from "@effect/ai-cloudflare";
import { OpenAiClient, OpenAiLanguageModel } from "@effect/ai-openai-compat";
import { Config, Layer } from "effect";
import type { TraitsConfig } from "traits";

const accountId = Config.String("TRAITS_CLOUDFLARE_ACCOUNT_ID");
const apiToken = Config.Redacted("TRAITS_CLOUDFLARE_API_TOKEN");

// Clef is served by Workers AI's Decisions API.
const layerCloudflareClient = CloudflareClient.layerConfig({
  accountId,
  apiKey: apiToken,
});

// DeepSeek is served by Workers AI's OpenAI-compatible endpoint, which reuses
// the same account ID and API token.
const layerWorkersAiChatClient = OpenAiClient.layerConfig({
  apiKey: apiToken,
  apiUrl: accountId.pipe(
    Config.map((id) => `https://api.cloudflare.com/client/v4/accounts/${id}/ai/v1`),
  ),
});

export default {
  layerDecisionModel: CloudflareDecisionModel.layer({ model: "clef" }).pipe(
    Layer.provide(layerCloudflareClient),
  ),
  layerLanguageModel: OpenAiLanguageModel.layer({
    model: "@cf/deepseek-ai/deepseek-v4.1-flash-1214",
    config: { strictJsonSchema: true },
  }).pipe(Layer.provide(layerWorkersAiChatClient)),
} satisfies TraitsConfig;
