import { TinyFish } from "@tiny-fish/sdk";

/**
 * Creates a server-side TinyFish SDK client using `TINYFISH_API_KEY`.
 */
export function getTinyFishClient(): TinyFish {
  const apiKey = process.env.TINYFISH_API_KEY?.trim();
  if (!apiKey) {
    throw new Error(
      "TINYFISH_API_KEY is missing. Set it in promt/.env.local before calling TinyFish."
    );
  }
  return new TinyFish({ apiKey });
}

