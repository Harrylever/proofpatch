import { buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";

/*
  The closing call to action from the redesign artifact (Main.dc.html): a dark plate with
  two corner triangles — the split mark at full size — and the blue way in.
*/
export function ClosingCta() {
  return (
    <section aria-labelledby="closing-title" className="relative overflow-hidden bg-lab px-8 py-20 text-[#fbfaf9] sm:px-16 sm:py-28">
      <div className="relative max-w-[620px]">
        <h2
          id="closing-title"
          className="m-0 font-heading text-[clamp(2.25rem,5vw,4rem)] leading-[0.98] font-semibold tracking-[-0.045em]"
        >
          Point it at a repo.
          <br />
          See the proof.
        </h2>
        <p className="mt-6 mb-10 max-w-[46ch] text-lg leading-[1.65] text-lab-quiet">
          Start with your own public repo or one of the demo apps. Where the worker can sandbox it, the sandbox is destroyed afterwards.
        </p>
        <a href="#run" className={cn(buttonVariants({ size: "lg" }), "rounded-none bg-signal px-7 text-[15px] font-medium hover:bg-[#0f36b0]")}>
          Run a proof
        </a>
      </div>
    </section>
  );
}
