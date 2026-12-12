import { NextResponse } from "next/server";
import { APIError, APIStatusError, FetchFormat } from "@tiny-fish/sdk";
import { getTinyFishClient } from "@/lib/tinyfish";

type TinyFishActionRequest =
  | { action: "search"; query: string; page?: number }
  | { action: "fetch"; urls: string[]; format?: "markdown" | "html" | "json" }
  | { action: "agent"; url: string; goal: string };

/**
 * Handles server-side TinyFish requests (`search`, `fetch`, and `agent`).
 */
export async function POST(request: Request) {
  let body: TinyFishActionRequest;
  try {
    body = (await request.json()) as TinyFishActionRequest;
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }

  try {
    const client = getTinyFishClient();

    if (body.action === "search") {
      if (!body.query?.trim()) {
        return NextResponse.json({ error: "query is required" }, { status: 400 });
      }
      const data = await client.search.query({
        query: body.query.trim(),
        page: body.page,
      });
      return NextResponse.json(data);
    }

    if (body.action === "fetch") {
      if (!Array.isArray(body.urls) || body.urls.length === 0) {
        return NextResponse.json(
          { error: "urls must be a non-empty array" },
          { status: 400 }
        );
      }
      const format =
        body.format === "html"
          ? FetchFormat.Html
          : body.format === "json"
            ? FetchFormat.Json
            : FetchFormat.Markdown;

      const data = await client.fetch.getContents({
        urls: body.urls,
        format,
      });
      return NextResponse.json(data);
    }

    if (body.action === "agent") {
      if (!body.url?.trim() || !body.goal?.trim()) {
        return NextResponse.json(
          { error: "url and goal are required" },
          { status: 400 }
        );
      }
      const data = await client.agent.run({
        url: body.url.trim(),
        goal: body.goal.trim(),
      });
      return NextResponse.json(data);
    }

    return NextResponse.json(
      { error: "Unsupported action. Use 'search', 'fetch', or 'agent'." },
      { status: 400 }
    );
  } catch (error) {
    if (error instanceof APIStatusError) {
      return NextResponse.json(
        { error: error.message, code: error.code },
        { status: error.statusCode }
      );
    }
    if (error instanceof APIError) {
      return NextResponse.json({ error: error.message }, { status: 502 });
    }
    const message =
      error instanceof Error ? error.message : "TinyFish request failed";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
