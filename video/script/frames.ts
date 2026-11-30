import { timeline } from "../src/timeline";
const { chapters } = timeline();
for (const c of chapters) console.log(c.chapter.id, c.from, c.frames);
