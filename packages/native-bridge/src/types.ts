export type TampilokaPlatform = "web" | "capacitor" | "tauri";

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
  printReceipt(payload: ReceiptPrintPayload): Promise<void>;
}

export interface NotificationPayload {
  title: string;
  body: string;
  tag?: string;
}

export interface NotificationBridge {
  notify(payload: NotificationPayload): Promise<void>;
}

export interface AuthBrowserBridge {
  openAuthUrl(url: string): Promise<void>;
  onDeepLink?(handler: (url: string) => void): () => void;
}

export interface ScannerBridge {
  scanBarcode(): Promise<string | null>;
}

export interface NativeBridge {
  readonly platform: TampilokaPlatform;
  readonly storage: SecureStorageBridge;
  readonly printer: PrinterBridge;
  readonly notifications: NotificationBridge;
  readonly authBrowser: AuthBrowserBridge;
  readonly scanner: ScannerBridge;
}
