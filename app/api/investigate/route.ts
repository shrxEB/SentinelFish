import { connection, NextResponse } from "next/server";
import {
  runInvestigation,
  type InvestigateRequest,
  type StreamProgressEvent,
} from "@/lib/threat-engine";

/**
 * Returns workspace defaults and configured intelligence engines.
 */
export async function GET() {
  await connection();
  return NextResponse.json({
    defaultWorkspacePath: process.cwd(),
    engines: {
      tinyfish: Boolean(process.env.TINYFISH_API_KEY?.trim()),
      gemini: Boolean(process.env.GEMINI_API_KEY?.trim()),
    },
  });
}

/**
 * Streams real-time TinyFish + workspace investigation events as Server-Sent Events (SSE).
 */
export async function POST(request: Request) {
  let body: InvestigateRequest;
  try {
    body = (await request.json()) as InvestigateRequest;
  } catch {
    return NextResponse.json({ error: "Invalid JSON payload" }, { status: 400 });
  }

  const encoder = new TextEncoder();

  const stream = new ReadableStream({
    async start(controller) {
      const send = (event: StreamProgressEvent) => {
        controller.enqueue(encoder.encode(`data: ${JSON.stringify(event)}\n\n`));
      };

      try {
        await runInvestigation(body, send);
      } catch (error) {
        const message =
          error instanceof Error ? error.message : "Investigation failed";
        send({ type: "error", message });
      } finally {
        controller.close();
      }
    },
  });

  return new Response(stream, {
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
    },
  });
}

