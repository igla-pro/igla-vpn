/*
 * JNI interface matching amneziawg-android v3.1.20260814.
 * Upstream: https://github.com/amnezia-vpn/amneziawg-android
 * SPDX-License-Identifier: Apache-2.0
 *
 * Modified for igLA: low-level declarations only, no separate VpnService.
 */
package org.amnezia.awg;

/** Native entry points. Load the optional library only upon explicit use. */
public final class GoBackend {
    private GoBackend() {}
    static { System.loadLibrary("wg-go"); }

    public static native String awgGetConfig(int handle);
    public static native int awgGetSocketV4(int handle);
    public static native int awgGetSocketV6(int handle);
    public static native void awgTurnOff(int handle);
    public static native int awgTurnOn(String ifName, int tunFd, String settings);
    public static native String awgVersion();
}
