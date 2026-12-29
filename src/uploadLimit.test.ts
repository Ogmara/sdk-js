import { describe, expect, it, vi } from 'vitest';
import { OgmaraClient } from './client';
import { WalletSigner } from './auth';
import { maxUploadFileBytes, uploadTimeoutMs } from './uploadLimit';

const MIB = 1024 * 1024;

describe('upload limit', () => {
  it('is the owner\'s, with room for encryption', () => {
    expect(maxUploadFileBytes({ max_upload_bytes: 50 * MIB })).toBe(50 * MIB - 16);
    expect(maxUploadFileBytes({ max_upload_bytes: 0 })).toBe(0);
  });

  it('is just under 10 MiB when the node names none, or nonsense', () => {
    for (const h of [undefined, null, {}, { max_upload_bytes: '50' }, { max_upload_bytes: -1 }, { max_upload_bytes: NaN }]) {
      const max = maxUploadFileBytes(h);
      expect(max).toBeGreaterThan(9.9 * MIB);
      expect(max).toBeLessThan(10 * MIB);
    }
  });

  it('gives large files more time, up to the node\'s own limit', () => {
    expect(uploadTimeoutMs(0, 30_000)).toBe(30_000);
    expect(uploadTimeoutMs(50 * MIB, 30_000)).toBe(830_000);
    expect(uploadTimeoutMs(5000 * MIB, 30_000)).toBe(930_000);
  });

  it('is used by uploadMedia', async () => {
    vi.useFakeTimers();
    try {
      const client = new OgmaraClient({ nodeUrl: 'http://127.0.0.1:1', timeout: 1000 });
      client.withSigner(await WalletSigner.fromHex('11'.repeat(32)));
      vi.spyOn(client as any, 'authHeaders').mockResolvedValue({});
      let signal: AbortSignal | undefined;
      vi.spyOn(client as any, 'fetchNode').mockImplementation((async (_u: string, init: RequestInit) => {
        signal = init.signal!;
        return new Promise((_, reject) => signal!.addEventListener('abort', () => reject(new Error('aborted'))));
      }) as any);
      const failed = client.uploadMedia(new Blob([new Uint8Array(MIB)]), undefined, { encrypted: true }).catch((e) => e.message);
      await vi.advanceTimersByTimeAsync(16_900);
      expect(signal?.aborted).toBe(false);
      await vi.advanceTimersByTimeAsync(200);
      expect(await failed).toBe('aborted');
    } finally {
      vi.useRealTimers();
    }
  });
});
