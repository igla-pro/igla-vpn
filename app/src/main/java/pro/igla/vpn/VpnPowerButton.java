package pro.igla.vpn;
import android.animation.*;
import android.content.Context;
import android.graphics.*;
import android.graphics.drawable.Drawable;
import android.view.animation.*;
import android.widget.Button;
import static pro.igla.vpn.PowerMotionPolicy.Phase;
/** Centered icon/label with a finite state transition and a pending-only ring. */
final class VpnPowerButton extends Button {
 private final Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);
 private final float density;
 private Phase phase=Phase.OFF;
 private float blend,flash,angle;
 private boolean initialized,motionVisible;
 private ValueAnimator transition,spinner;
 VpnPowerButton(Context c){
  super(c);density=getResources().getDisplayMetrics().density;
  setAllCaps(false);setSingleLine(true);setTextSize(17);setTextColor(Color.WHITE);
  setTypeface(Typeface.create("sans-serif-medium",Typeface.NORMAL));
  setBackground(new android.graphics.drawable.ColorDrawable(Color.TRANSPARENT));setWillNotDraw(false);setStateListAnimator(null);setPadding(0,0,0,0);
  setMinWidth(0);setMinimumWidth(0);setMinHeight(0);setMinimumHeight(0);
  Drawable icon=c.getDrawable(R.drawable.ic_vpn_power).mutate();icon.setTint(Color.WHITE);
  // Retain a normal Button and its accessibility/compound-drawable semantics.
  icon.setBounds(0,0,dp(44),dp(44));setCompoundDrawables(null,icon,null,null);
  setText(PowerMotionPolicy.label(phase));
 }
 private int dp(float n){return Math.round(n*density);}
 private boolean animateNow(){return motionVisible&&isAttachedToWindow()&&isShown()&&ValueAnimator.areAnimatorsEnabled();}
 private float target(){return phase==Phase.ON?1f:phase==Phase.CONNECTING?.45f:0f;}
 void setMotionVisible(boolean visible){
  if(motionVisible==visible)return;motionVisible=visible;
  if(!animateNow()){cancelMotion();blend=target();flash=0;invalidate();}
  else syncSpinner();
 }
 void setPhase(Phase next){
  if(initialized&&phase==next)return;
  boolean first=!initialized;initialized=true;phase=next;setText(PowerMotionPolicy.label(next));
  if(transition!=null){transition.cancel();transition=null;}
  if(first||!animateNow()){blend=target();flash=0;invalidate();}
  else {
   final float from=blend,to=target();
   transition=ValueAnimator.ofFloat(0,1);transition.setDuration(540);transition.setInterpolator(new DecelerateInterpolator());
   transition.addUpdateListener(a->{float t=(float)a.getAnimatedValue();blend=from+(to-from)*t;flash=(float)Math.sin(Math.PI*t);invalidate();});
   transition.start();
  }
  syncSpinner();
 }
 private void syncSpinner(){
  if(!animateNow()||!PowerMotionPolicy.pending(phase)){if(spinner!=null){spinner.cancel();spinner=null;}angle=0;invalidate();return;}
  if(spinner!=null)return;
  spinner=ValueAnimator.ofFloat(0,360);spinner.setDuration(1450);spinner.setInterpolator(new LinearInterpolator());spinner.setRepeatCount(ValueAnimator.INFINITE);
  spinner.addUpdateListener(a->{angle=(float)a.getAnimatedValue();invalidate();});spinner.start();
 }
 private void cancelMotion(){if(transition!=null){transition.cancel();transition=null;}if(spinner!=null){spinner.cancel();spinner=null;}angle=0;}
 @Override protected void onDetachedFromWindow(){cancelMotion();blend=target();flash=0;super.onDetachedFromWindow();}
 @Override protected void onAttachedToWindow(){super.onAttachedToWindow();syncSpinner();}
 @Override public void onVisibilityAggregated(boolean visible){super.onVisibilityAggregated(visible);if(!visible){cancelMotion();blend=target();flash=0;}else syncSpinner();}
 private static int mix(int a,int b,float f){
  f=Math.max(0,Math.min(1,f));return Color.rgb(Math.round(Color.red(a)+(Color.red(b)-Color.red(a))*f),Math.round(Color.green(a)+(Color.green(b)-Color.green(a))*f),Math.round(Color.blue(a)+(Color.blue(b)-Color.blue(a))*f));
 }
 @Override protected void onDraw(Canvas c){
  float cx=getWidth()/2f,cy=getHeight()/2f,r=Math.min(cx,cy)-dp(12);if(r<=0)return;
  float press=isPressed()&&isEnabled()?.975f:1f;
  c.save();c.scale(press,press,cx,cy);
  p.setStyle(Paint.Style.FILL);p.setShader(new RadialGradient(cx,cy,r+dp(11),new int[]{0x0044c9ff,0x0044c9ff,(Math.round(56*blend+62*flash)<<24)|0x0044c9ff,0x0044c9ff},new float[]{0,.70f,.87f,1},Shader.TileMode.CLAMP));c.drawCircle(cx,cy,r+dp(11),p);
  p.setShader(new LinearGradient(cx-r,cy-r,cx+r,cy+r,mix(0xff315bd3,0xff008fc8,blend),mix(0xff2828a4,0xff1634b6,blend),Shader.TileMode.CLAMP));c.drawCircle(cx,cy,r,p);
  p.setShader(null);p.setStyle(Paint.Style.STROKE);p.setStrokeWidth(dp(1));p.setColor(0x6686beff);c.drawCircle(cx,cy,r-dp(.5f),p);
  if(PowerMotionPolicy.pending(phase)){
   float rr=r+dp(5);p.setStrokeWidth(dp(2.5f));p.setColor(0x385da6ff);c.drawCircle(cx,cy,rr,p);
   p.setColor(phase==Phase.CONNECTING?0xff77e5ff:0xffa4b9ff);p.setStrokeCap(Paint.Cap.ROUND);
   c.drawArc(cx-rr,cy-rr,cx+rr,cy+rr,-90+angle,102,false,p);p.setStrokeCap(Paint.Cap.BUTT);
  }else if(flash>0){p.setStrokeWidth(dp(2));p.setColor((Math.round(180*flash)<<24)|0x0077dcff);c.drawCircle(cx,cy,r+dp(3+6*flash),p);}
  p.setStyle(Paint.Style.FILL);p.setColor(Color.WHITE);p.setTypeface(getTypeface());p.setTextAlign(Paint.Align.CENTER);p.setTextSize(Math.min(getTextSize(),r*.26f));
  String label=getText().toString();while(p.measureText(label)>r*1.72f&&p.getTextSize()>dp(9))p.setTextSize(p.getTextSize()-1);
  Paint.FontMetrics fm=p.getFontMetrics();float th=fm.descent-fm.ascent,iconSize=Math.min(dp(44),r*.57f),gap=dp(12);
  float top=PowerMotionPolicy.iconTop(cy,r,iconSize,gap,th);
  Drawable icon=getCompoundDrawables()[1];if(icon!=null){c.save();c.translate(cx-iconSize/2,top);c.scale(iconSize/dp(44),iconSize/dp(44));icon.draw(c);c.restore();}
  c.drawText(label,cx,top+iconSize+gap-fm.ascent,p);
  c.restore();
 }
}
