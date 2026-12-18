package pro.igla.vpn;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.ColorFilter;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.PixelFormat;
import android.graphics.RadialGradient;
import android.graphics.Rect;
import android.graphics.Shader;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.InsetDrawable;
import android.graphics.drawable.RippleDrawable;
import android.view.Gravity;
import android.widget.Button;
import static pro.igla.vpn.PowerMotionPolicy.Phase;

/** Keep native button semantics, text, icon and ripple. Only the background is custom. */
final class VpnPowerButton extends Button {
    private static final int HALO_INSET_DP = 10;
    private final boolean light;
    private Phase phase;

    VpnPowerButton(Context context) {
        super(context);
        light = IglaUi.load(context).light;
        setAllCaps(false);
        setSingleLine(true);
        setTextSize(18);
        setAutoSizeTextTypeUniformWithConfiguration(11, 18, 1,
                android.util.TypedValue.COMPLEX_UNIT_SP);
        setTextColor(Color.WHITE);
        setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        setGravity(Gravity.CENTER);
        setStateListAnimator(null);
        setMinWidth(0);
        setMinimumWidth(0);
        setMinHeight(0);
        setMinimumHeight(0);
        setIncludeFontPadding(false);
        setBackgroundTintList(null);
        Drawable icon = context.getDrawable(R.drawable.ic_vpn_power).mutate();
        icon.setTint(Color.WHITE);
        icon.setBounds(0, 0, dp(48), dp(48));
        setCompoundDrawables(null, icon, null, null);
        setCompoundDrawablePadding(dp(12));
        setElevation(0); // The soft shadow and halo are inside the drawable, not clipped by the parent.
        setPhase(Phase.OFF);
    }

    private int dp(int n) {
        return Math.round(n * getResources().getDisplayMetrics().density);
    }

    private void centerContent(int h) {
        int vertical = h > 0 ? Math.max(dp(12), (h - dp(90)) / 2) : dp(22);
        setPadding(dp(18), vertical, dp(18), vertical);
    }

    @Override protected void onSizeChanged(int w, int h, int oldw, int oldh) {
        super.onSizeChanged(w, h, oldw, oldh);
        centerContent(h);
    }

    void setPhase(Phase next) {
        if (phase == next) return;
        phase = next;
        setText(PowerMotionPolicy.label(next));
        GradientDrawable mask = new GradientDrawable();
        mask.setShape(GradientDrawable.OVAL);
        mask.setColor(Color.WHITE);
        setBackground(new RippleDrawable(ColorStateList.valueOf(0x30ffffff),
                new PowerSkin(getResources().getDisplayMetrics().density, dp(HALO_INSET_DP), light, next),
                new InsetDrawable(mask, dp(HALO_INSET_DP))));
        setBackgroundTintList(null);
        centerContent(getHeight());
    }

    /** Layered, density-independent recreation of the approved luminous blue power control. */
    private static final class PowerSkin extends Drawable {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final float density, inset;
        private final boolean light, on, pending;
        private float cx, cy, radius, haloRadius, shadowY, shadowRadius;
        private Shader face, reflection, innerRim, rim, halo, shadow;
        private int alpha = 255;

        PowerSkin(float density, float inset, boolean light, Phase phase) {
            this.density = density;
            this.inset = inset;
            this.light = light;
            on = phase == Phase.ON;
            pending = PowerMotionPolicy.pending(phase);
        }

        @Override protected void onBoundsChange(Rect bounds) {
            super.onBoundsChange(bounds);
            cx = bounds.exactCenterX();
            cy = bounds.exactCenterY();
            float extent = Math.min(bounds.width(), bounds.height()) / 2f;
            radius = extent - inset;
            if (radius <= 0) return;
            haloRadius = extent;
            shadowY = cy + 3 * density;
            shadowRadius = extent - 3 * density;
            int[] faceColors = on
                    ? new int[]{0xff00d8e9, 0xff0079c8, 0xff0752c7, 0xff0437a8}
                    : pending
                    ? new int[]{0xff23b9dd, 0xff1169c4, 0xff1b4fab, 0xff243a8f}
                    : new int[]{0xff5899e4, 0xff326ec8, 0xff2854ad, 0xff203d89};
            face = new LinearGradient(cx-radius*.82f, cy-radius*.9f,
                    cx+radius*.86f, cy+radius*.94f, faceColors,
                    new float[]{0f,.38f,.76f,1f}, Shader.TileMode.CLAMP);
            reflection = new RadialGradient(cx-radius*.55f, cy-radius*.70f, radius*1.28f,
                    new int[]{on ? 0x60b8ffff : 0x48e1f0ff, on ? 0x2000faff : 0x14b6deff, 0x00ffffff},
                    new float[]{0f,.40f,1f}, Shader.TileMode.CLAMP);
            innerRim = new RadialGradient(cx, cy, radius,
                    new int[]{0x00ffffff, 0x00ffffff, on ? 0x5543eaff : 0x285cafff, on ? 0xb500ecff : 0x667bb6ff},
                    new float[]{0f,.83f,.96f,1f}, Shader.TileMode.CLAMP);
            rim = new LinearGradient(cx-radius, cy-radius, cx+radius, cy+radius,
                    on ? new int[]{0xfff8ffff,0xffb8faff,0xff4acaff,0xffe1fcff}
                       : new int[]{light ? 0xffe0efff : 0xff9dd3ff,0xff86b7ed,0xff4a80cd,0xffa8d6ff},
                    new float[]{0f,.32f,.70f,1f}, Shader.TileMode.CLAMP);
            float edge = radius / haloRadius;
            int haloColor = on ? 0x8800dfff : pending ? 0x553bbcff : light ? 0x303c8bdc : 0x40378ef5;
            halo = new RadialGradient(cx,cy,haloRadius,
                    new int[]{haloColor, haloColor, haloColor & 0x00ffffff},
                    new float[]{0f,edge,1f},Shader.TileMode.CLAMP);
            int shadowColor = light ? 0x66306ac4 : 0x99000728;
            shadow = new RadialGradient(cx,shadowY,shadowRadius,
                    new int[]{shadowColor,shadowColor,shadowColor & 0x00ffffff},
                    new float[]{0f,Math.min(.98f,radius/shadowRadius),1f},
                    Shader.TileMode.CLAMP);
        }

        private void circle(Canvas canvas, Shader shader, float x, float y, float r) {
            paint.setStyle(Paint.Style.FILL);
            paint.setShader(shader);
            canvas.drawCircle(x,y,r,paint);
        }

        @Override public void draw(Canvas canvas) {
            if (radius <= 0 || face == null) return;
            paint.setAlpha(alpha);
            circle(canvas,shadow,cx,shadowY,shadowRadius);
            circle(canvas,halo,cx,cy,haloRadius);
            circle(canvas,face,cx,cy,radius);
            circle(canvas,reflection,cx,cy,radius);
            circle(canvas,innerRim,cx,cy,radius);
            paint.setShader(rim);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeWidth(density * (on ? 2.5f : 1.8f));
            canvas.drawCircle(cx,cy,radius-paint.getStrokeWidth()/2f,paint);
            paint.setShader(null);
            paint.setStyle(Paint.Style.FILL);
        }

        @Override public void setAlpha(int value) { alpha = value; invalidateSelf(); }
        @Override public void setColorFilter(ColorFilter filter) { paint.setColorFilter(filter); invalidateSelf(); }
        @Override public int getOpacity() { return PixelFormat.TRANSLUCENT; }
    }
}
