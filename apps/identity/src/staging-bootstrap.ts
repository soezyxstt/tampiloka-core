export default {
  fetch(): Response {
    return Response.json({ ok: false, service: "tampiloka-identity" }, { status: 503 });
  },
};
