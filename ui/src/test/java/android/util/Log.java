/* SPDX-License-Identifier: Apache-2.0 */

package android.util;

import java.io.PrintWriter;
import java.io.StringWriter;

/** Discarding test double for {@code android.util.Log}; see docs/workarounds.md#androidutillog-test-double-in-jvm-unit-tests. */
public final class Log {
    private Log() { }

    public static int v(final String tag, final String msg) { return 0; }
    public static int v(final String tag, final String msg, final Throwable tr) { return 0; }
    public static int d(final String tag, final String msg) { return 0; }
    public static int d(final String tag, final String msg, final Throwable tr) { return 0; }
    public static int i(final String tag, final String msg) { return 0; }
    public static int i(final String tag, final String msg, final Throwable tr) { return 0; }
    public static int w(final String tag, final String msg) { return 0; }
    public static int w(final String tag, final String msg, final Throwable tr) { return 0; }
    public static int w(final String tag, final Throwable tr) { return 0; }
    public static int e(final String tag, final String msg) { return 0; }
    public static int e(final String tag, final String msg, final Throwable tr) { return 0; }

    /** Returns the stack trace as text, as the platform method does. */
    public static String getStackTraceString(final Throwable tr) {
        final StringWriter text = new StringWriter();
        tr.printStackTrace(new PrintWriter(text));
        return text.toString();
    }
}
