export function stopCamera(stream: MediaStream): void {
  for (const track of stream.getTracks()) track.stop();
}

export function hasFrontCamera(stream: MediaStream): boolean {
  const [track] = stream.getVideoTracks();
  return track?.readyState === "live" && track.getSettings().facingMode === "user";
}

export async function openCamera(facing: "front-only" | "rear-preferred"): Promise<MediaStream> {
  if (!navigator.mediaDevices?.getUserMedia) throw new Error("Kamera tidak tersedia.");
  const stream = await navigator.mediaDevices.getUserMedia({
    audio: false,
    video: {
      facingMode: facing === "front-only" ? { exact: "user" } : { ideal: "environment" },
      width: { ideal: 1280 },
      height: { ideal: 960 },
    },
  });
  if (facing === "front-only" && !hasFrontCamera(stream)) {
    stopCamera(stream);
    throw new Error("Perangkat tidak dapat mengonfirmasi kamera depan.");
  }
  return stream;
}

export function captureFrame(video: HTMLVideoElement, maxEdge = 960): HTMLCanvasElement {
  if (!video.videoWidth || !video.videoHeight || video.readyState < HTMLMediaElement.HAVE_CURRENT_DATA) {
    throw new Error("Kamera masih menyiapkan gambar.");
  }
  const scale = Math.min(1, maxEdge / Math.max(video.videoWidth, video.videoHeight));
  const canvas = document.createElement("canvas");
  canvas.width = Math.max(1, Math.round(video.videoWidth * scale));
  canvas.height = Math.max(1, Math.round(video.videoHeight * scale));
  const context = canvas.getContext("2d");
  if (!context) throw new Error("Gambar kamera tidak dapat dibaca.");
  context.drawImage(video, 0, 0, canvas.width, canvas.height);
  return canvas;
}

export function encodeJpeg(canvas: HTMLCanvasElement): Promise<Blob> {
  return new Promise((resolve, reject) => {
    canvas.toBlob((blob) => {
      if (blob?.type === "image/jpeg" && blob.size) resolve(blob);
      else reject(new Error("Foto tidak dapat disimpan."));
    }, "image/jpeg", 0.8);
  });
}
