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

/** Native Button draw path, including visible text and compound icon. */
final class VpnPowerButton extends Button {
    private Phase phase;
    VpnPowerButton(Context context){
        super(context);
        setAllCaps(false);setSingleLine(true);setTextSize(17);
        setAutoSizeTextTypeUniformWithConfiguration(11,17,1,android.util.TypedValue.COMPLEX_UNIT_SP);
        setTextColor(Color.WHITE);setTypeface(Typeface.create("sans-serif-medium",Typeface.NORMAL));
        setGravity(Gravity.CENTER);setStateListAnimator(null);setMinWidth(0);setMinimumWidth(0);
        setMinHeight(0);setMinimumHeight(0);setIncludeFontPadding(false);
        setBackgroundTintList(null);
        Drawable icon=context.getDrawable(R.drawable.ic_vpn_power).mutate();icon.setTint(Color.WHITE);
        icon.setBounds(0,0,dp(40),dp(40));setCompoundDrawables(null,icon,null,null);
        setCompoundDrawablePadding(dp(10));setPadding(dp(12),dp(22),dp(12),dp(22));
        setPhase(Phase.OFF);
    }
    private int dp(int n){return Math.round(n*getResources().getDisplayMetrics().density);}
    @Override protected void onSizeChanged(int w,int h,int oldw,int oldh){
        super.onSizeChanged(w,h,oldw,oldh);
        int vertical=Math.max(dp(12),(h-dp(78))/2);
        setPadding(dp(12),vertical,dp(12),vertical);
    }
    void setPhase(Phase next){
        if(phase==next)return;
        phase=next;setText(PowerMotionPolicy.label(next));
        int[] colors=next==Phase.ON?new int[]{0xff00bddd,0xff0871ce,0xff123db5}:next==Phase.CONNECTING?new int[]{0xff1a9cce,0xff1758a8,0xff233a8b}:new int[]{0xff4e8bd7,0xff3564ba,0xff284895};
        GradientDrawable circle=new GradientDrawable(GradientDrawable.Orientation.TL_BR,colors);
        circle.setShape(GradientDrawable.OVAL);circle.setStroke(dp(2),next==Phase.ON?0xffa7eaff:0xff9bbde9);
        setBackground(new RippleDrawable(ColorStateList.valueOf(0x44ffffff),circle,null));
        setBackgroundTintList(null);
        int v=getHeight()>0?Math.max(dp(12),(getHeight()-dp(78))/2):dp(22);
        setPadding(dp(12),v,dp(12),v);setElevation(dp(next==Phase.ON?6:2));
    }
}
