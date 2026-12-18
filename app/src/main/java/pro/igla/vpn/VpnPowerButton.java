package pro.igla.vpn;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.view.Gravity;
import android.widget.Button;
import static pro.igla.vpn.PowerMotionPolicy.Phase;

/** Use Android's native Button rendering, not a custom Canvas-only hit target. */
final class VpnPowerButton extends Button {
    private Phase phase;

    VpnPowerButton(Context context) {
        super(context);
        setAllCaps(false);
        setSingleLine(true);
        setTextSize(17);
        setAutoSizeTextTypeUniformWithConfiguration(11,17,1,android.util.TypedValue.COMPLEX_UNIT_SP);
        setTextColor(Color.WHITE);
        setTypeface(Typeface.create("sans-serif-medium",Typeface.NORMAL));
        setGravity(Gravity.CENTER);
        setStateListAnimator(null);
        setMinWidth(0);setMinimumWidth(0);
        setMinHeight(0);setMinimumHeight(0);
        Drawable icon=context.getDrawable(R.drawable.ic_vpn_power).mutate();
        icon.setTint(Color.WHITE);
        icon.setBounds(0,0,dp(40),dp(40));
        setCompoundDrawables(null,icon,null,null);
        setCompoundDrawablePadding(dp(10));
        setPhase(Phase.OFF);
    }

    private int dp(int n){return Math.round(n*getResources().getDisplayMetrics().density);}

    void setPhase(Phase next) {
        if(phase==next)return;
        phase=next;
        setText(PowerMotionPolicy.label(next));
        int top=next==Phase.ON?0xff008fc8:next==Phase.CONNECTING?0xff167caf:0xff315bd3;
        int bottom=next==Phase.ON?0xff1634b6:0xff2828a4;
        GradientDrawable circle=new GradientDrawable(GradientDrawable.Orientation.TL_BR,new int[]{top,bottom});
        circle.setShape(GradientDrawable.OVAL);
        circle.setStroke(dp(1),0xff86beff);
        setBackground(new RippleDrawable(ColorStateList.valueOf(0x55ffffff),circle,null));
        // Explicit padding keeps the icon & label inside the circle on small screens.
        setPadding(dp(8),dp(22),dp(8),dp(22));
    }
}
