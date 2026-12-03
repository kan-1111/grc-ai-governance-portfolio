export default {
  async fetch(request, env) {
    // 1. Handle CORS preflight
    if (request.method === "OPTIONS") {
      return new Response(null, {
        headers: {
          "Access-Control-Allow-Origin": "*", // After production, change to your GitHub Pages domain
          "Access-Control-Allow-Methods": "POST, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Authorization",
        },
      });
    }

    if (request.method !== "POST") {
      return new Response("Method not allowed", { status: 405 });
    }

    // 2. Verify the frontend's Bearer token (if you set API_KEY)
    const authHeader = request.headers.get("Authorization");
    if (env.API_KEY && authHeader !== `Bearer ${env.API_KEY}`) {
      return new Response("Unauthorized", { status: 401 });
    }

    try {
      const { prompt } = await request.json();
      if (!prompt) {
        return new Response("Missing prompt", { status: 400 });
      }

      // 3. Call Workers AI FLUX model
      const imageStream = await env.AI.run(
        "@cf/stabilityai/stable-diffusion-xl-base-1.0",
        { prompt: prompt, steps: 8 }
      );

      // 4. Return binary image with CORS headers
      return new Response(imageStream, {
        headers: {
          "Content-Type": "image/png",
          "Access-Control-Allow-Origin": "*", // After production, change to your GitHub Pages domain
        },
      });
    } catch (err) {
      return new Response(JSON.stringify({ error: err.message }), {
        status: 500,
        headers: {
          "Content-Type": "application/json",
          "Access-Control-Allow-Origin": "*",
        },
      });
    }
  },
};
