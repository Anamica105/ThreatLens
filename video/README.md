# ThreatLens walkthrough video

A ~3½-minute product walkthrough built with Playwright (capture) and Remotion (composition). The video is narrated and captioned, with "For leadership" and "For analysts" callout cards on every chapter. Every number on screen is read from the running app at capture time.

## Build

You need the app running: the API on `:8000` and the web app on `:3000`.

```powershell
cd video
npm install
npx playwright install chromium
npm run build        # capture -> narration -> recordings -> captions -> render
```

The output is `out/threatlens-walkthrough.mp4` (1920×1080, 30 fps) and `out/threatlens-walkthrough.srt`.

| Step | Script | Writes |
| --- | --- | --- |
| Stills + live facts | `npm run capture` (`capture/capture.ts`) | `public/shots/*.png`, `public/facts.json` |
| Narration | `npm run tts` (`script/tts.ts`) | `public/vo/*.wav`, `public/vo/timing.json` |
| Screen recordings | `npm run record [chapter …]` (`capture/record.ts`) | `public/rec/*.mp4`, `public/rec/rec.json` |
| Captions | `npx tsx script/srt.ts` | `out/threatlens-walkthrough.srt` |
| Render | `npm run render` | `out/threatlens-walkthrough.mp4` |

All of these files are generated and git-ignored, so run the build before type-checking or opening the Studio. To preview, run `npm run studio` (or the `video-studio` launch config, on port 3100).

## How it works

- **Script:** `script/chapters.ts` is the single source of truth. It holds the narration (which doubles as the captions), the callout cards, the planned dwell time and the fallback still beats for each chapter. Each chapter lasts at least its planned dwell time, and longer if the narration needs it.
- **Narration:**
  - The default voice is the offline Windows voice (Microsoft Zira).
  - Set `ELEVENLABS_API_KEY` or `OPENAI_API_KEY` to use that service instead; only the narration text is sent.
  - `TTS=none` renders captions only.
- **Recordings:**
  - Chapters 2–9 are continuous recordings of the real app, choreographed to the caption timings.
  - Chrome runs at `--force-device-scale-factor=2`, so text stays sharp when Remotion zooms in.
  - At that size the screencast only reaches about 11 fps. Scrolls are therefore instant jumps that the composition dissolves across, and page navigations hold the previous frame until the new page has loaded.
- **Composition:** `src/components/Screen.tsx` (`RecScreen`) plays each recording with eased zooms, a ring at each click, and labels. A chapter without a recording falls back to its 2× stills.

Remotion is free for individuals and companies of up to three people; larger companies need a company licence (https://www.remotion.dev/license).
