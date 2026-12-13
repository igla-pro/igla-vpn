package pro.igla.vpn;

import android.net.VpnService;
import android.os.ParcelFileDescriptor;

import java.io.IOException;

/** Owns the Android TUN descriptor. Engines receive the borrowed descriptor number. */
final class TunLease implements AutoCloseable {
    private final ParcelFileDescriptor descriptor;

    private TunLease(ParcelFileDescriptor descriptor) {
        this.descriptor = descriptor;
    }

    static TunLease establish(VpnService.Builder builder) {
        ParcelFileDescriptor descriptor = builder.establish();
        if (descriptor == null) throw new SecurityException("Android VPN permission unavailable");
        return new TunLease(descriptor);
    }

    int fd() {
        return descriptor.getFd();
    }

    @Override public void close() throws IOException {
        descriptor.close();
    }
}
