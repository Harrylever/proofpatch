import { buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";

/*
  The closing call to action from the redesign artifact (Main.dc.html): a dark plate with
  two corner triangles — the split mark at full size — and the blue way in.
*/
export function ClosingCta() {
  return (
    <section aria-labelledby="closing-title" className="relative mt-24 overflow-hidden bg-lab px-14 py-20 text-[#fbfaf9] sm:px-14 sm:py-20">
      <div
        aria-hidden
        className="absolute top-[-80px] right-[-80px] size-[420px] bg-pass"
        style={{ clipPath: "polygon(100% 0, 100% 100%, 0 100%)" }}
      />
      <div
        aria-hidden
        className="absolute top-[-100px] right-[-60px] size-[420px] bg-fail"
        style={{ clipPath: "polygon(0 0, 100% 0, 0 100%)" }}
      />
      <div className="relative max-w-[620px]">
        <h2
          id="closing-title"
          className="m-0 font-heading text-[clamp(2.25rem,5vw,4rem)] leading-[0.95] font-black tracking-[-0.045em]"
        >
          Point it at a repo.
          <br />
          See the proof.
        </h2>
        <p className="mt-6 mb-8 text-lg leading-[1.55] text-lab-quiet">
          Start with your own public repo or one of the demo apps. It runs in a sandbox that is destroyed afterwards.
        </p>
        <a href="#run" className={cn(buttonVariants({ size: "lg" }), "rounded-none px-7 tracking-[0.1em] uppercase")}>
          Run a proof
          <span aria-hidden className="ml-2 font-mono font-normal">
            ↗
          </span>
        </a>
      </div>
    </section>
  );
}
