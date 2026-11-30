import { Composition } from "remotion";
import { FPS } from "../script/chapters";
import { timeline } from "./timeline";
import { Walkthrough } from "./Walkthrough";

export function Root() {
  return (
    <Composition id="Walkthrough" component={Walkthrough} durationInFrames={timeline().total} fps={FPS} width={1920} height={1080} />
  );
}
