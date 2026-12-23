package io.github.dflippojr.payerworkbench.diagnostics;

import io.github.dflippojr.payerworkbench.core.Finding;
import io.github.dflippojr.payerworkbench.core.Redactor;
import io.github.dflippojr.payerworkbench.core.Severity;

/**
 * Whether a recorded text was masked where a check looks, so that its result could be wrong. A check asks only about
 * the text it reads, and only after it found nothing decisive there: a mask elsewhere, or beside the evidence, changes
 * nothing. What it could not judge it reports as one {@link #notJudged} finding, in place of its PASS.
 */
final class Masked {

    private Masked() {
    }

    /** Whether nothing of {@code text} is left but the mask, so not even its format is known. */
    static boolean whole(String text) {
        return text != null && text.strip().equals(Redactor.MASK);
    }

    /** Whether any part of {@code text} was masked. */
    static boolean in(String text) {
        return text != null && text.contains(Redactor.MASK);
    }

    /** Whether words of a reason may stand behind a mask in {@code text}; the signature of a JWT holds none. */
    static boolean mayHideWords(String text) {
        return in(text) && in(DiscoveryServicesCheck.withoutJwtMask(text));
    }

    /** Whether {@code text} ends in a mask, which may have taken any part that followed with it. */
    static boolean toTheEnd(String text) {
        return text != null && text.strip().endsWith(Redactor.MASK);
    }

    /** What is left of {@code text} without its masks. */
    static String visible(String text) {
        return text.replace(Redactor.MASK, "");
    }

    /** The characters of {@code text} that are left, which the text had at least. */
    static int visibleLength(String text) {
        return visible(text).length();
    }

    /** The finding for a result that depends on a masked text; {@code subject} is what the check would have judged. */
    static Finding notJudged(String checkId, String subject, String why, String evidence) {
        return new Finding(checkId, Severity.INFO, subject + " could not be judged, the text was masked",
                why + " The workbench masks what may be a credential before any check reads it, so this part of the "
                        + "run was not verified; it is neither a pass nor a failure.",
                evidence,
                "Read the original text on the payer's side, or ask the payer to leave credentials and their names "
                        + "out of it, then run again.");
    }
}
