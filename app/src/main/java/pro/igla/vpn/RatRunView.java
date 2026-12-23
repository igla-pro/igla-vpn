package pro.igla.vpn;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.PorterDuff;
import android.graphics.PorterDuffColorFilter;
import android.graphics.RectF;
import android.os.SystemClock;
import android.view.View;

/** The approved image remains the resting pose. During a run only the two legs
 * are articulated; the original head, tail, body and diagonal cutouts stay intact. */
final class RatRunView extends View {
    private static final float W=432f,H=252f;
    private final Bitmap logo;
    private final Paint imagePaint=new Paint(Paint.ANTI_ALIAS_FLAG|Paint.FILTER_BITMAP_FLAG);
    private final Paint legPaint=new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF imageBounds=new RectF(0,0,W,H);
    private final Path[][] poses={null,pose1(),pose2(),pose3()};
    private boolean running;
    private int color;
    private long startedAt;

    RatRunView(Context context,int color){
        super(context);
        logo=BitmapFactory.decodeResource(getResources(),R.drawable.ic_rat_brand);
        setColor(color);
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
    }

    void setColor(int value){
        if(color==value)return;
        color=value;
        imagePaint.setColorFilter(new PorterDuffColorFilter(value,PorterDuff.Mode.SRC_IN));
        legPaint.setColor(value);
        invalidate();
    }
    void setRunning(boolean value){
        if(running==value)return;
        running=value;
        startedAt=SystemClock.uptimeMillis();
        invalidate();
    }

    @Override protected void onDraw(Canvas canvas){
        super.onDraw(canvas);
        if(logo==null)return;
        boolean animate=running && isShown() && getWindowVisibility()==VISIBLE && ValueAnimator.areAnimatorsEnabled();
        long elapsed=animate?Math.max(0,SystemClock.uptimeMillis()-startedAt):0;
        int frame=animate?RatMotionPolicy.frame(elapsed):0;
        // Leave a little vertical room for the stride; the emblem never travels
        // horizontally, and the touch target and toolbar layout never change.
        float scale=Math.min(getWidth()/W,getHeight()/(H+8));
        if(scale<=0)return;
        int all=canvas.save();
        canvas.translate((getWidth()-W*scale)*.5f,(getHeight()-H*scale)*.5f);
        canvas.scale(scale,scale);
        canvas.translate(0,RatMotionPolicy.bob(frame));
        if(frame==0){
            canvas.drawBitmap(logo,null,imageBounds,imagePaint);
        }else{
            int body=canvas.save();
            canvas.clipOutRect(0,183,125,H);
            canvas.clipOutRect(250,179,W,H);
            canvas.drawBitmap(logo,null,imageBounds,imagePaint);
            canvas.restoreToCount(body);
            for(Path leg:poses[frame])canvas.drawPath(leg,legPaint);
        }
        canvas.restoreToCount(all);
        if(animate)postInvalidateDelayed(RatMotionPolicy.FRAME_MS-elapsed%RatMotionPolicy.FRAME_MS);
    }

    private static Path[] pose1(){
        Path back=new Path();
        back.moveTo(80,178);
        back.cubicTo(94,174,115,176,130,180);
        back.lineTo(126,206);
        back.cubicTo(116,210,108,206,102,201);
        back.cubicTo(99,209,108,218,123,224);
        back.lineTo(140,232);
        back.cubicTo(121,232,104,227,93,219);
        back.cubicTo(80,209,74,193,80,178);
        back.close();
        Path front=new Path();
        front.moveTo(269,176);
        front.lineTo(316,176);
        front.cubicTo(309,192,303,199,292,208);
        front.cubicTo(302,216,321,221,338,236);
        front.lineTo(349,246);
        front.cubicTo(324,239,304,233,283,224);
        front.cubicTo(266,217,255,210,258,202);
        front.cubicTo(261,192,266,181,269,176);
        front.close();
        return new Path[]{back,front};
    }
    private static Path[] pose2(){
        Path back=new Path();
        back.moveTo(80,178);
        back.cubicTo(95,178,115,178,130,181);
        back.lineTo(126,206);
        back.cubicTo(113,210,105,212,104,221);
        back.cubicTo(112,227,131,233,149,244);
        back.cubicTo(127,243,111,241,98,233);
        back.cubicTo(83,225,77,202,80,178);
        back.close();
        Path front=new Path();
        front.moveTo(269,176);
        front.lineTo(316,176);
        front.cubicTo(309,190,301,199,291,207);
        front.cubicTo(281,220,263,226,246,232);
        front.lineTo(226,244);
        front.cubicTo(236,229,248,221,255,214);
        front.cubicTo(252,209,255,198,262,186);
        front.close();
        return new Path[]{back,front};
    }
    private static Path[] pose3(){
        Path back=new Path();
        back.moveTo(80,178);
        back.cubicTo(95,177,114,177,130,182);
        back.lineTo(126,205);
        back.cubicTo(113,209,97,206,82,215);
        back.lineTo(43,246);
        back.lineTo(58,223);
        back.lineTo(32,239);
        back.cubicTo(48,213,58,195,80,178);
        back.close();
        Path front=new Path();
        front.moveTo(269,176);
        front.lineTo(316,176);
        front.cubicTo(315,190,325,199,338,205);
        front.cubicTo(355,213,374,225,385,239);
        front.lineTo(400,249);
        front.lineTo(376,239);
        front.cubicTo(354,229,335,227,316,225);
        front.cubicTo(290,222,270,216,256,204);
        front.close();
        return new Path[]{back,front};
    }
}
