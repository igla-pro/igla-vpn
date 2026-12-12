package pro.igla.vpn;

import android.content.Context;
import android.graphics.*;
import android.view.View;

/** A compact mountain panorama drawn at the current display density. */
final class Landscape extends View {
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private boolean active;
    private final Path mask = new Path();
    private final Path line = new Path();
    private final Shader idleSky = sky(0xff465ca0);
    private final Shader activeSky = sky(0xff22877c);
    private final Shader shade = new LinearGradient(80, 0, 285, 0, 0xff15263d, 0x0015263d, Shader.TileMode.CLAMP);

    private static Shader sky(int color) {
        return new RadialGradient(299, 72, 207, color, 0xff15263d, Shader.TileMode.CLAMP);
    }

    Landscape(Context context) { super(context); }

    void setActive(boolean value) {
        if (active == value) return;
        active = value;
        invalidate();
    }

    private void ridge(Canvas canvas, int color, float... points) {
        paint.setColor(color);
        line.reset();
        line.moveTo(0, 150);
        for (int i = 0; i < points.length; i += 2) line.lineTo(points[i], points[i + 1]);
        line.lineTo(360, 150);
        line.close();
        canvas.drawPath(line, paint);
    }

    @Override protected void onSizeChanged(int w, int h, int oldW, int oldH) {
        mask.reset();
        float r = 22 * getResources().getDisplayMetrics().density;
        mask.addRoundRect(0, 0, w, h, r, r, Path.Direction.CW);
    }

    @Override protected void onDraw(Canvas c) {
        float w = getWidth(), h = getHeight();
        c.clipPath(mask);
        c.scale(w / 360, h / 150);
        int light = active ? 0xff68f6c5 : 0xffa7bcff;
        paint.setShader(active ? activeSky : idleSky);
        c.drawRect(0, 0, 360, 150, paint);
        paint.setShader(null);
        for (int i = 0; i < 42; i++) {
            paint.setColor(0x89e5faff);
            c.drawCircle(173 + i * 67 % 186, 5 + i * 43 % 82, i % 5 == 0 ? 1 : .5f, paint);
        }
        for (int i = 3; i >= 0; i--) {
            paint.setColor(light);
            paint.setAlpha(i == 0 ? 255 : 22);
            c.drawCircle(302, 56, 23 + 10 * i, paint);
        }
        ridge(c, active ? 0xff359c94 : 0xff637bba, 0,133, 176,92, 205,104, 246,62, 274,85,
                306,72, 317,78, 353,46, 360,52);
        ridge(c, active ? 0xff176065 : 0xff364d83, 0,140, 198,119, 246,62, 239,84, 254,80,
                286,106, 338,81, 360,94);
        ridge(c, active ? 0xff104353 : 0xff24395d, 0,142, 194,126, 229,104, 258,117,
                295,91, 308,97, 348,65, 360,75);
        ridge(c, 0xff101f33, 0,143, 123,133, 165,138, 208,121, 259,136, 292,124,
                319,119, 360,96);
        paint.setShader(shade);
        c.drawRect(0, 0, 360, 150, paint);
        paint.setShader(null);
    }
}
