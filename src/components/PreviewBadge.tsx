import { useI18n } from "../i18n";
import { StatusPill } from "./StatusPill";

/** The Preview word, shared with text-only places such as a native select option. */
export const previewLabel = { en: "Preview", zhTW: "預覽" } as const;

/** Marks a value that came from a Preview route, such as a Cloudflare source audit. */
export function PreviewBadge() {
  const { text } = useI18n();
  return <StatusPill className="preview-badge" dot={false} label={text(previewLabel)} tone="info" />;
}
