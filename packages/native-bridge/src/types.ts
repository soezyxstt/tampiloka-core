export type TampilokaPlatform = "web" | "capacitor" | "tauri";

export type NativeBridgeErrorCode =
  | "BRIDGE_UNAVAILABLE"
  | "PRINTER_FAILED"
  | "SCANNER_FAILED"
  | "NOTIFICATION_FAILED"
  | "AUTH_BROWSER_FAILED"
  | "SECURE_STORAGE_UNAVAILABLE";

export class NativeBridgeError extends Error {
  readonly code: NativeBridgeErrorCode;
  override readonly cause?: unknown;

  constructor(code: NativeBridgeErrorCode, message?: string, cause?: unknown) {
    super(message ?? code);
    this.name = "NativeBridgeError";
    this.code = code;
    this.cause = cause;
  }
}

export interface BridgeFallbackOptions {
  /**
   * Explicitly opt in to falling back to the web bridge implementation when
   * the native plugin is unavailable or fails. Defaults to `false`.
   */
  allowWebFallback?: boolean;
}

export interface SecureStorageBridge {
  get(key: string): Promise<string | null>;
  set(key: string, value: string): Promise<void>;
  remove(key: string): Promise<void>;
}

export interface ReceiptPrintPayload {
  title: string;
  html?: string;
  escposBase64?: string;
  paperWidthMm?: 58 | 80;
}

export interface PrinterBridge {
  printReceipt(
    payload: ReceiptPrintPayload,
    options?: BridgeFallbackOptions,
  ): Promise<void>;
}

export interface NotificationPayload {
  title: string;
  body: string;
  tag?: string;
}

export interface NotificationBridge {
  notify(
    payload: NotificationPayload,
    options?: BridgeFallbackOptions,
  ): Promise<void>;
}

export interface AuthBrowserBridge {
  openAuthUrl(url: string): Promise<void>;
  onDeepLink?(handler: (url: string) => void): () => void;
}

export interface ScannerBridge {
  scanBarcode(options?: BridgeFallbackOptions): Promise<string | null>;
}

export interface NativeBridge {
  readonly platform: TampilokaPlatform;
  readonly storage: SecureStorageBridge;
  readonly printer: PrinterBridge;
  readonly notifications: NotificationBridge;
  readonly authBrowser: AuthBrowserBridge;
  readonly scanner: ScannerBridge;
}
