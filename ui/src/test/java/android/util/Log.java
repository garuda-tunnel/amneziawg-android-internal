/* SPDX-License-Identifier: Apache-2.0 */

package android.util;

import java.io.PrintWriter;
import java.io.StringWriter;

/**
 * Test double for {@code android.util.Log} in JVM unit tests: it shadows the mockable android.jar
 * class, whose methods throw, so production code that logs can run. It discards every message.
 * Every other android.jar call still throws, so a test that reaches one fails.
 */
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
