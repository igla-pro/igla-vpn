package pro.igla.vpn;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.*;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.widget.Button;
import static pro.igla.vpn.PowerMotionPolicy.Phase;

/** Accessible native button with a deliberately centered, density-independent visual. */
final class VpnPowerButton extends Button {
    private Phase phase;
    private final Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Drawable icon;
    private final boolean light;
    VpnPowerButton(Context context) {
        super(context);
        light=IglaUi.load(context).light;
        setAllCaps(false);
        setSingleLine(true);
        setTextSize(17);
        setStateListAnimator(null);
        setMinWidth(0);setMinimumWidth(0);setMinHeight(0);setMinimumHeight(0);
        setPadding(0,0,0,0);
        setBackground(null);
        GradientDrawable mask=new GradientDrawable();mask.setShape(GradientDrawable.OVAL);mask.setColor(Color.WHITE);
        setForeground(new RippleDrawable(ColorStateList.valueOf(0x33ffffff),null,new android.graphics.drawable.InsetDrawable(mask,dp(12))));
        icon=context.getDrawable(R.drawable.ic_vpn_power).mutate();icon.setTint(Color.WHITE);
        setPhase(Phase.OFF);
    }
    private int dp(int n){return Math.round(n*getResources().getDisplayMetrics().density);}
    void setPhase(Phase next) {
        if(phase==next)return;
        phase=next;setText(PowerMotionPolicy.label(next));invalidate();
    }
    @Override protected void onDraw(Canvas c){
        float x=getWidth()/2f,y=getHeight()/2f,r=Math.min(x,y)-dp(12);
        if(r<=0)return;
        boolean active=phase==Phase.ON, busy=phase==Phase.CONNECTING||phase==Phase.DISCONNECTING;
        int aura=active?(light?0x664bb9f7:0x8800d9fa):(light?0x294b8bd5:0x443c7cce);
        p.setStyle(Paint.Style.FILL);
        p.setShader(new RadialGradient(x,y,r+dp(12),new int[]{aura,aura,0x00000000},new float[]{0f,.74f,1f},Shader.TileMode.CLAMP));
        c.drawCircle(x,y,r+dp(12),p);
        int[] fill=active?new int[]{0xff00c8e8,0xff0868c7,0xff083bb6}:busy?new int[]{0xff1a9cce,0xff1758a8,0xff233a8b}:new int[]{0xff4e8bd7,0xff3564ba,0xff284895};
        p.setShader(new LinearGradient(x-r,y-r,x+r,y+r,fill,new float[]{0f,.48f,1f},Shader.TileMode.CLAMP));
        c.drawCircle(x,y,r,p);
        p.setShader(new LinearGradient(x-r,y-r,x+r,y+r,new int[]{active?0xfff3ffff:0xffb6d6f7,active?0xff45e3ff:0xff709dd9,0xff93b8ff},null,Shader.TileMode.CLAMP));
        p.setStyle(Paint.Style.STROKE);p.setStrokeWidth(dp(2));c.drawCircle(x,y,r-dp(1),p);
        p.setShader(null);p.setStyle(Paint.Style.FILL);
        float iconSize=Math.min(dp(42),r*.57f), gap=dp(12);
        p.setTypeface(Typeface.create("sans-serif-medium",Typeface.NORMAL));
        p.setTextSize(Math.min(getTextSize(),r*.24f));String label=getText().toString();
        float maxWidth=r*1.65f;
        if(p.measureText(label)>maxWidth)p.setTextSize(p.getTextSize()*maxWidth/p.measureText(label));
        Paint.FontMetrics fm=p.getFontMetrics();float th=fm.descent-fm.ascent;
        float start=y-(iconSize+gap+th)/2f;
        icon.setBounds(Math.round(x-iconSize/2),Math.round(start),Math.round(x+iconSize/2),Math.round(start+iconSize));icon.draw(c);
        p.setColor(Color.WHITE);p.setTextAlign(Paint.Align.CENTER);c.drawText(label,x,start+iconSize+gap-fm.ascent,p);
    }
}
