import { definitionsFor, scriptJson } from "./glossary-links.js";

// A lesson renders the blocks extract_lessons.py captured, in order, as the
// markup they already are. The one block it replaces is the lesson-status
// line, which is numbering rather than content and belongs to the course.
//
// The definitions of the glossary terms the lesson links to go into the page
// as JSON, for glossary-popover.js. Only those terms, so no page carries the
// whole glossary. Without JavaScript the JSON is inert and the links work.
export default function Lesson({ lesson, total, terms = [] }) {
  const blocks = lesson.record.blocks;
  const definitions = definitionsFor(blocks, terms);
  return (
    <main id="main-content" tabIndex={-1}>
      {blocks.map((block, i) =>
        block.attrs && block.attrs.class === "lesson-status" ? (
          <LessonStatus key={i} number={lesson.lesson_number} total={total} />
        ) : (
          <div key={i} dangerouslySetInnerHTML={{ __html: block.html }} />
        )
      )}
      {Object.keys(definitions).length > 0 && (
        <script type="application/json" id="glossary-terms"
                dangerouslySetInnerHTML={{ __html: scriptJson(definitions) }} />
      )}
    </main>
  );
}

function LessonStatus({ number, total }) {
  return (
    <section className="lesson-status" aria-label="Lesson progress">
      <div>
        <strong>Lesson {number} of {total}</strong>
        <span>Complete the lesson and quick check, then record your progress.</span>
      </div>
      <button className="button" type="button" data-mark-complete aria-pressed="false">
        Mark lesson complete
      </button>
    </section>
  );
}
