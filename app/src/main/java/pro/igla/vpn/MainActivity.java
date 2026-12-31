package pro.igla.vpn;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.content.res.ColorStateList;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.text.*;
import android.view.*;
import android.widget.*;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import static pro.igla.vpn.IglaApp.State;

public final class MainActivity extends Activity {
    private static final int VPN = 1, NOTIFICATIONS = 2, EXPORT = 3, IMPORT_FILE = 4, IMPORT_QR = 5, AWG_VPN = 6, BYEDPI_VPN = 7, BYEDPI_COMPARE_VPN = 8;
    private int BG,PANEL,INK,MUTED,MINT,BLUE,PEACH,EDGE,SELECTED;
    private IglaUi palette;
    private final android.os.Handler themeHandler=new android.os.Handler(android.os.Looper.getMainLooper());
    private final Runnable themeTick=new Runnable(){
        @Override public void run(){
            if(!resumed)return;
            if(IglaUi.load(MainActivity.this).light!=palette.light){recreate();return;}
            if(IglaUiPolicy.AUTO.equals(IglaUi.mode(MainActivity.this)))themeHandler.postDelayed(this,60000L);
        }
    };
    private void showThemeMenu(){
        String mode=IglaUi.mode(this);
        String[] values={IglaUiPolicy.LIGHT,IglaUiPolicy.DARK,IglaUiPolicy.AUTO};
        int selected=mode.equals(values[0])?0:mode.equals(values[1])?1:2;
        new AlertDialog.Builder(this).setTitle("Оформление")
            .setSingleChoiceItems(new String[]{"Светлая","Тёмная","Авто · 07:00–19:00"},selected,(dialog,i)->{
                dialog.dismiss();
                if(!values[i].equals(mode)){IglaUi.saveMode(this,values[i]);recreate();}
            }).setNegativeButton("Отмена",null).show();
    }
    private FrameLayout screens;
    private View homeScreen,serverScreen,routingScreen,settingsScreen;
    private int screen;
    private LinearLayout subscriptionToolbar;
    private Button subscriptionRefresh,subscriptionDelete,subscriptionInfo,subscriptionClear;
    private LinearLayout announcementBanner;
    private String announcementKey="";
    private TextView homeServer,homeProtocol,homeMeasured,homeStatus,providerStatus,homeGatewayTotal;
    private LinearLayout categoryChips;
    private int latencySort=0;
    private boolean groupByIp;
    private int serverPage;
    private static final int DEFAULT_PAGE_SIZE=300;
    private int pageSize=DEFAULT_PAGE_SIZE;
    private LinearLayout pageBar;
    private Button pagePrev,pageNext;
    private TextView pageLabel;
    private String sourceFilter="",categorySignature="",categoryFilter="";
    private String renderedSourceRevision,renderedSourceFilter;
    private java.util.Set<String> sourceMembers=null;
    private List<Profile> categoriesFrom;private String lastCategoryFilter;
    private boolean readingImportFile,wasImporting;
    private android.widget.Toast currentNotice;
    private void importNotice(String message){
        if(message==null||message.trim().isEmpty())return;
        runOnUiThread(()->{
            if(isFinishing()||isDestroyed())return;
            if(currentNotice!=null)currentNotice.cancel();
            currentNotice=android.widget.Toast.makeText(this,message,android.widget.Toast.LENGTH_SHORT);
            currentNotice.show();
        });
    }
    private VpnPowerButton power;
    private RatRunView brandLogo;
    private String lastScanFocus="";
    private static final long SCAN_FOLLOW_IDLE_MS=5000L;
    private long lastUserInteraction;
    private boolean userTouchActive, userListScrolling;
    private final Runnable resumeScanFollow=()->{if(screen==1&&subscriptionScanLocked())focusScanItem();};
    private Button navHome,navServers,navRouting,navSettings,homeRoutingPreset;
    private boolean gatewayPreparing;
    private long gatewayWaitUntil;
    private int gatewayWaitType;
    private final Runnable gatewayWaitTick=()->awaitGatewaySession();
    private LinearLayout homeSection;
    private IglaApp app;
    private TextView status, heroName, summary, report,gatewayTraffic;
    private ProgressBar scanProgressBar;
    private GatewayTrafficGraph gatewayGraph;
    private Button load, stop, scan, engineChoice, protocolChoice, share, transparentShare, homeSpeed;
    private LinearLayout homeProfileSelectors,routingProfileSelectors;
    private ProfileCatalog.Use routingProfileUse;
    private Switch vpnByeDpiSwitch;
    private int modeSettingsTab=0;
    private static final int SETTINGS_VPN=0,SETTINGS_DPI=1,SETTINGS_WHITELIST=2,SETTINGS_DIRECT=3,SETTINGS_SUBSCRIPTIONS=4,SETTINGS_GENERAL=5;
    private View homeServerCard;
    private TextView modeInfo, udpNotice;
    private final Runnable hideUdpNotice=()->{if(udpNotice!=null)udpNotice.setVisibility(View.GONE);};
    private final java.util.IdentityHashMap<Profile,Boolean> byeDpiCompatibility=new java.util.IdentityHashMap<>();
    private String compatibilityEngine="";
    private boolean compatibilityChain;
    private State lastRenderedState;
    private boolean checkOnly, scanPending, scanAfterStop, autoPending, scanResume;
    private double scanMinimum = 2.0;
    private long scanMaxPing=ScanPolicy.DEFAULT_MAX_PING_MS;
    private boolean scanThroughTun=false;
    private ScanTimeouts scanTimeouts=ScanTimeouts.DEFAULT;
    private boolean scanDeleteBad=true;
    private boolean scanAutoHy2Insecure=false;
    private boolean scanByeDpi;
    private boolean showingHy2Offer;
    private String pendingScanEngine;
    private String protocolFilter="";
    private String securityFilter="",transportFilter="",flowFilter="",byeDpiFilter="";
    private ListView servers;
    private FrameLayout serverDragHost;
    private ImageView dragPreview;
    private android.graphics.Bitmap dragBitmap;
    private Profile draggedProfile;
    private List<Profile> dragList;
    private List<Integer> dragOrder;
    private boolean dragGesture,dragMoved,dragOrderChanged,dragLayoutPending;
    private int dragPointer=-1,dragLeft,dragWidth,dragHeight;
    private float dragStartY,dragY,dragGrabY;
    private final Runnable dragFrame=new Runnable(){@Override public void run(){
        if(draggedProfile==null||!dragMoved)return;
        if(!canContinueServerDrag()){finishProfileDrag(false);return;}
        int h=servers.getHeight(),edge=Math.min(dp(64),h/3);
        if(edge>0){
            float amount=dragY<edge?-(edge-dragY)/edge:dragY>h-edge?(dragY-(h-edge))/edge:0;
            int step=Math.round(Math.max(-1f,Math.min(1f,amount))*dp(14));
            if(step!=0&&servers.canScrollVertically(Integer.signum(step)))servers.scrollListBy(step);
        }
        updateProfileDrop();serverDragHost.postOnAnimation(this);
    }};
    private final ServerSelection exportSelection=new ServerSelection();
    private LinearLayout selectionBar;
    private TextView selectionCount;
    private Button selectionActions;
    private ServerList adapter;
    private IglaBrandBackdrop landscape;
    private EditText filter;
    private boolean resumed, compact;
    private List<Profile> displayed;

    private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }

    private GradientDrawable shape(int color, int radius, int edge) {
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(color);
        bg.setCornerRadius(dp(radius));
        if (edge != 0) bg.setStroke(dp(1), edge);
        return bg;
    }

    private GradientDrawable brandGradient(int start,int end,int radius,boolean border){
        GradientDrawable d=new GradientDrawable(GradientDrawable.Orientation.TL_BR,new int[]{start,end});d.setCornerRadius(dp(radius));if(border)d.setStroke(dp(1),EDGE);return d;
    }
    private LinearLayout box(boolean vertical) {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(vertical ? LinearLayout.VERTICAL : LinearLayout.HORIZONTAL);
        layout.setGravity(vertical ? Gravity.START : Gravity.CENTER_VERTICAL);
        return layout;
    }

    private void flex(LinearLayout parent, View child) {
        parent.addView(child, new LinearLayout.LayoutParams(0, -2, 1));
    }

    private TextView text(String title, int size, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(title);
        t.setTextSize(size);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        t.setSingleLine();
        t.setEllipsize(TextUtils.TruncateAt.END);
        return t;
    }

    private Button button(String label, int color, int background) {
        Button b = new Button(this);
        b.setAllCaps(false);
        b.setText(label);
        b.setTextSize(14);
        b.setTextColor(color);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setMinHeight(dp(42));
        b.setMinimumHeight(dp(42));
        b.setGravity(Gravity.CENTER);
        b.setPadding(dp(12), dp(9), dp(12), dp(9));
        b.setStateListAnimator(null);
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x405588aa),
                shape(background, 14, 0), null));
        return b;
    }

    private final class PasteField extends EditText {
        private boolean pasteTouch,secretField,secretVisible;
        private void maskSecret(){
            setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD);
            secretField=true;secretVisible=false;drawEye();
        }
        private void toggleSecret(){
            int start=getSelectionStart(),end=getSelectionEnd();secretVisible=!secretVisible;
            setTransformationMethod(secretVisible?null:android.text.method.PasswordTransformationMethod.getInstance());
            if(start>=0&&end>=0)setSelection(start,end);drawEye();
        }
        private void drawEye(){
            android.graphics.drawable.Drawable icon=new android.graphics.drawable.Drawable(){
                private final android.graphics.Paint p=new android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG);
                @Override public void draw(android.graphics.Canvas c){
                    float x=getBounds().exactCenterX(),y=getBounds().exactCenterY(),u=dp(1);
                    p.setColor(isEnabled()?BLUE:MUTED);p.setStyle(android.graphics.Paint.Style.STROKE);p.setStrokeWidth(dp(2));
                    android.graphics.Path path=new android.graphics.Path();path.moveTo(x-11*u,y);path.quadTo(x,y-15*u,x+11*u,y);path.quadTo(x,y+15*u,x-11*u,y);path.close();c.drawPath(path,p);c.drawCircle(x,y,3*u,p);
                    if(secretVisible)c.drawLine(x-10*u,y-10*u,x+10*u,y+10*u,p);
                }
                @Override public void setAlpha(int a){p.setAlpha(a);}
                @Override public void setColorFilter(android.graphics.ColorFilter f){p.setColorFilter(f);}
                @Override public int getOpacity(){return android.graphics.PixelFormat.TRANSLUCENT;}
            };
            icon.setBounds(0,0,pasteWidth,dp(26));setCompoundDrawablesRelative(null,null,icon,null);setCompoundDrawablePadding(dp(4));
        }
        private final int pasteWidth=dp(44);
        PasteField(){super(MainActivity.this);}
        void addPasteAction(){
            android.graphics.drawable.Drawable icon=new android.graphics.drawable.Drawable(){
                private final android.graphics.Paint paint=new android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG);
                @Override public void draw(android.graphics.Canvas c){
                    android.graphics.Rect r=getBounds();float x=r.exactCenterX(),y=r.exactCenterY(),u=dp(1);
                    paint.setColor(isEnabled()?BLUE:MUTED);paint.setAlpha(255);paint.setStyle(android.graphics.Paint.Style.STROKE);paint.setStrokeWidth(dp(2));
                    c.drawRoundRect(x-8*u,y-8*u,x+8*u,y+10*u,2*u,2*u,paint);
                    paint.setStyle(android.graphics.Paint.Style.FILL);paint.setColor(PANEL);c.drawRoundRect(x-4*u,y-11*u,x+4*u,y-5*u,2*u,2*u,paint);
                    paint.setStyle(android.graphics.Paint.Style.STROKE);paint.setColor(isEnabled()?BLUE:MUTED);c.drawRoundRect(x-4*u,y-11*u,x+4*u,y-5*u,2*u,2*u,paint);
                }
                @Override public void setAlpha(int alpha){paint.setAlpha(alpha);}
                @Override public void setColorFilter(android.graphics.ColorFilter filter){paint.setColorFilter(filter);}
                @Override public int getOpacity(){return android.graphics.PixelFormat.TRANSLUCENT;}
            };
            icon.setBounds(0,0,pasteWidth,dp(26));
            setCompoundDrawablesRelative(null,null,icon,null);
            setCompoundDrawablePadding(dp(4));
        }
        private boolean pasteHit(float x){
            return getLayoutDirection()==View.LAYOUT_DIRECTION_RTL?x<=getPaddingLeft()+pasteWidth+dp(4):x>=getWidth()-getPaddingRight()-pasteWidth-dp(4);
        }
        @Override public boolean onTouchEvent(MotionEvent event){
            if(isEnabled()&&event.getActionMasked()==MotionEvent.ACTION_DOWN&&pasteHit(event.getX())&&getCompoundDrawablesRelative()[2]!=null){pasteTouch=true;return true;}
            if(pasteTouch){
                if(event.getActionMasked()==MotionEvent.ACTION_UP){pasteTouch=false;if(pasteHit(event.getX())){if(secretField)toggleSecret();else pasteClipboard(this);}}
                else if(event.getActionMasked()==MotionEvent.ACTION_CANCEL)pasteTouch=false;
                return true;
            }
            return super.onTouchEvent(event);
        }
        @Override public void onInitializeAccessibilityNodeInfo(android.view.accessibility.AccessibilityNodeInfo info){
            super.onInitializeAccessibilityNodeInfo(info);
            if(isEnabled()){info.addAction(new android.view.accessibility.AccessibilityNodeInfo.AccessibilityAction(android.R.id.paste,"Вставить из буфера"));
                if(secretField)info.addAction(new android.view.accessibility.AccessibilityNodeInfo.AccessibilityAction(0x01020000,secretVisible?"Скрыть значение":"Показать значение"));}
        }
        @Override public boolean performAccessibilityAction(int action,Bundle args){
            if(action==0x01020000&&secretField&&isEnabled()){toggleSecret();return true;}
            if(action==android.R.id.paste&&isEnabled()){pasteClipboard(this);return true;}
            return super.performAccessibilityAction(action,args);
        }
    }
    private void pasteClipboard(EditText input){
        android.content.ClipboardManager clipboard=getSystemService(android.content.ClipboardManager.class);
        android.content.ClipData clip=clipboard==null?null:clipboard.getPrimaryClip();
        CharSequence value=clip==null||clip.getItemCount()==0?null:clip.getItemAt(0).getText();
        if(value==null){importNotice("В буфере нет текста");return;}
        input.setText(value);input.setSelection(input.length());
    }
    private EditText field(String hint) {
        PasteField edit = new PasteField();
        edit.setSingleLine();
        edit.setTextSize(15);
        edit.setHint(hint);
        edit.setTextColor(INK);
        edit.setHintTextColor(MUTED);
        edit.setPadding(dp(14), dp(10), dp(6), dp(10));
        edit.setMinimumHeight(dp(48));
        edit.setBackground(shape(PANEL, 14, EDGE));
        edit.addPasteAction();
        return edit;
    }

    @Override public void onCreate(Bundle saved) {
        palette=IglaUi.load(this);setTheme(palette.theme());
        super.onCreate(saved);
        BG=palette.bg;PANEL=palette.panel;INK=palette.ink;MUTED=palette.muted;MINT=palette.accent;BLUE=palette.blue;PEACH=palette.warning;EDGE=palette.edge;SELECTED=palette.selected;
        palette.bars(this);
        screen=saved==null?0:IglaUiPolicy.screen(saved.getInt("screen",0));
        modeSettingsTab=saved==null?activeModeSettings():Math.max(0,Math.min(SETTINGS_GENERAL,saved.getInt("modeSettingsTab",SETTINGS_VPN)));
        groupByIp=getPreferences(MODE_PRIVATE).getBoolean("groupByIp",false);
        pageSize=getPreferences(MODE_PRIVATE).getInt("serverPageSize",DEFAULT_PAGE_SIZE);
        if(pageSize!=50&&pageSize!=100&&pageSize!=200&&pageSize!=300)pageSize=DEFAULT_PAGE_SIZE;
        serverPage=saved==null?0:saved.getInt("serverPage",0);
        categoryFilter=saved==null?"":saved.getString("categoryFilter","");
        sourceFilter=SubscriptionSources.canonicalSource(saved==null?getPreferences(MODE_PRIVATE).getString("selectedSubscription",""):saved.getString("sourceFilter",""));
        checkOnly = saved != null && saved.getBoolean("checkOnly");
        scanPending = saved != null && saved.getBoolean("scanPending");
        scanResume = saved != null && saved.getBoolean("scanResume");
        autoPending = saved != null && saved.getBoolean("autoPending");
        double savedMinimum=2.0;
        try { savedMinimum=Double.parseDouble(getPreferences(MODE_PRIVATE).getString("scanMinimum","2.0")); }
        catch(NumberFormatException ignored) {}
        scanMinimum = saved == null ? savedMinimum : saved.getDouble("scanMinimum", savedMinimum);
        long storedMaxPing=getPreferences(MODE_PRIVATE).getLong("scanMaxPing",ScanPolicy.DEFAULT_MAX_PING_MS);
        // Migrate the former 500 ms default once; retain other explicit settings.
        if(!getPreferences(MODE_PRIVATE).getBoolean("scanPingV3",false)) {
            if(storedMaxPing==500) storedMaxPing=ScanPolicy.DEFAULT_MAX_PING_MS;
            getPreferences(MODE_PRIVATE).edit().putLong("scanMaxPing",storedMaxPing).putBoolean("scanPingV3",true).apply();
        }
        scanMaxPing=saved==null?storedMaxPing:saved.getLong("scanMaxPing",storedMaxPing);
        scanAfterStop=saved!=null && saved.getBoolean("scanAfterStop");
        scanTimeouts=saved==null?ScanTimeouts.DEFAULT:new ScanTimeouts(saved.getInt("scanHttpsSeconds",ScanTimeouts.DEFAULT.https),saved.getInt("scanSpeedSeconds",ScanTimeouts.DEFAULT.speed));
        scanThroughTun=saved==null?getPreferences(MODE_PRIVATE).getBoolean("scanThroughTun",false):saved.getBoolean("scanThroughTun");
        scanDeleteBad=saved==null?getPreferences(MODE_PRIVATE).getBoolean("scanPruneV2",true):saved.getBoolean("scanDeleteBad",true);
        scanByeDpi=saved!=null&&saved.getBoolean("scanByeDpi");
        scanAutoHy2Insecure=getPreferences(MODE_PRIVATE).getBoolean("scanAutoHy2Insecure",false);
        pendingScanEngine=saved==null?null:saved.getString("pendingScanEngine");
        protocolFilter=saved==null?"":saved.getString("protocolFilter","");
        if(saved!=null){securityFilter=saved.getString("securityFilter","");transportFilter=saved.getString("transportFilter","");flowFilter=saved.getString("flowFilter","");byeDpiFilter=saved.getString("byeDpiFilter","");}
        if(saved!=null&&screen==1)exportSelection.restore(saved.getStringArrayList("exportSelection"));
        app = (IglaApp) getApplication();
        compact = getResources().getConfiguration().screenHeightDp < 640;
        LinearLayout root = box(true);
        root.setBackground(brandGradient(palette.top,BG,0,false));
        int pad = dp(16);
        root.setPadding(pad,0,pad,dp(8));
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(pad + insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                    pad + insets.getSystemWindowInsetRight(), dp(8) + insets.getSystemWindowInsetBottom());
            return insets;
        });
        LinearLayout toolbar = box(false);
        int widthDp=getResources().getConfiguration().screenWidthDp;
        boolean narrow=widthDp<440;
        boolean stacked=widthDp<335||(widthDp<500&&getResources().getConfiguration().fontScale>1.2f);
        LinearLayout toolbarActions=stacked?box(false):toolbar;
        if(stacked)toolbarActions.setGravity(Gravity.END|Gravity.CENTER_VERTICAL);
        LinearLayout brand = box(false);
        brandLogo=new RatRunView(this,MUTED);
        brandLogo.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_YES);
        brandLogo.setContentDescription("Подключить VPN");
        brandLogo.setOnClickListener(v->{
            if(app.state==State.SCANNING){
                if(scan!=null&&scan.isEnabled())scan.performClick();
                return;
            }
            if(app.state==State.STARTING||app.state==State.SWITCHING){
                if(power!=null&&power.isEnabled())power.performClick();
                return;
            }
            if(app.state==State.ACTIVE)disconnect();
            else if(app.state==State.IDLE&&power!=null&&power.isEnabled())power.performClick();
        });
        brandLogo.setTag("brand-rat");
        LinearLayout.LayoutParams logoParams=new LinearLayout.LayoutParams(dp(narrow?84:98),dp(narrow?52:60));
        logoParams.bottomMargin=dp(6); // raise the logo 3dp without clipping its running animation
        brand.addView(brandLogo,logoParams);
        LinearLayout brandLabels = box(true);
        brandLabels.setPadding(dp(narrow?18:20),0,dp(6),0);
        TextView brandTitle = text(getString(R.string.app_name),narrow?17:20,INK,true);
        brandTitle.setSingleLine(false);
        brandTitle.setMaxLines(2);
        brandLabels.addView(brandTitle,-1,-2);
        TextView brandLink = text("by igLA Studio",12,MUTED,false);
        SpannableStringBuilder byline=new SpannableStringBuilder("by igLA Studio");
        byline.setSpan(new android.text.style.StyleSpan(android.graphics.Typeface.BOLD),3,7,android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        byline.setSpan(new android.text.style.ClickableSpan(){
            @Override public void onClick(View view){openBrandWebsite();}
            @Override public void updateDrawState(android.text.TextPaint ds){ds.setColor(MINT);ds.setUnderlineText(false);}
        },3,7,Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        brandLink.setText(byline);
        brandLink.setMovementMethod(android.text.method.LinkMovementMethod.getInstance());
        LinearLayout.LayoutParams brandLinkParams=new LinearLayout.LayoutParams(-1,-2);
        brandLinkParams.topMargin=dp(2);
        brandLabels.addView(brandLink,brandLinkParams);
        brand.addView(brandLabels,new LinearLayout.LayoutParams(0,-2,1));
        brand.setMinimumHeight(dp(48));
        brand.setFocusable(false);
        flex(toolbar,brand);
        load = button("Подписки ▾", MINT, SELECTED);
        load.setTag("subscriptions-menu");load.setContentDescription("Подписки, импорт и обновление");
        load.setOnClickListener(v -> showSubscriptionsMenu());
        load.setOnLongClickListener(v -> { if(canChoose()) showImport(); return true; });
        if(narrow){load.setTextSize(12);load.setPadding(dp(6),dp(9),dp(6),dp(9));}
        toolbarActions.addView(load);
        Button themeToggle=button("",MINT,0x00000000);themeToggle.setTag("home-theme-toggle");
        android.graphics.drawable.Drawable themeIcon=getDrawable(palette.light?R.drawable.ic_theme_moon:R.drawable.ic_theme_sun).mutate();
        themeIcon.setTint(INK);themeIcon.setBounds(0,0,dp(22),dp(22));
        themeToggle.setCompoundDrawables(themeIcon,null,null,null);themeToggle.setPadding(dp(9),dp(9),dp(9),dp(9));
        themeToggle.setContentDescription("Оформление: "+IglaUi.modeLabel(this));
        themeToggle.setOnClickListener(v->showThemeMenu());
        themeToggle.setTag("toolbar-theme-toggle");
        themeToggle.setGravity(Gravity.CENTER);
        toolbarActions.addView(themeToggle,dp(42),dp(42));
        root.addView(toolbar,-1,dp(narrow?62:66));
        if(stacked)root.addView(toolbarActions,-1,dp(44));
        providerStatus=text("Все VPN",13,MUTED,true);providerStatus.setTag("active-subscription");
        providerStatus.setPadding(dp(2),0,dp(2),0);
        providerStatus.setIncludeFontPadding(false);providerStatus.setGravity(Gravity.CENTER_VERTICAL);
        providerStatus.setMaxWidth(Integer.MAX_VALUE);providerStatus.setSingleLine(true);
        providerStatus.setEllipsize(TextUtils.TruncateAt.END);
        providerStatus.setOnClickListener(v->showSubscriptionPicker());providerStatus.setClickable(true);
        subscriptionToolbar=box(false);subscriptionToolbar.setGravity(Gravity.CENTER_VERTICAL);
        subscriptionToolbar.addView(providerStatus,new LinearLayout.LayoutParams(-2,dp(42)));
        subscriptionToolbar.addView(new View(this),new LinearLayout.LayoutParams(0,1,1));
        subscriptionRefresh=subscriptionIcon("↻","Обновить подписку",BLUE,()->refreshCurrentSource());
        subscriptionInfo=subscriptionIcon("gear","Свойства подписки",BLUE,()->{SubscriptionSources.Entry e=activeSubscription();if(e!=null)sourceActions(e);});
        subscriptionIcon("+","Добавить подписку",MINT,()->showAddSubscription());
        subscriptionIcon("save","Сохранить как…",MINT,()->showSaveSubscriptionAs());
        subscriptionIcon("export","Экспорт",BLUE,()->{if(canExport())showExport();});
        subscriptionDelete=subscriptionIcon("trash","Удалить подписку",0xffd32f2f,()->{SubscriptionSources.Entry e=activeSubscription();if(e!=null)confirmSubscriptionDelete(e);});
        ((LinearLayout.LayoutParams)subscriptionDelete.getLayoutParams()).setMarginStart(dp(3));
        subscriptionClear=subscriptionIcon("clear","Очистить список",0xffd32f2f,()->{if(!subscriptionChangeBlocked())confirmClearSubscription();});
        subscriptionToolbar.addOnLayoutChangeListener((v,l,top,right,bottom,ol,ot,or,ob)->{
            int width=right-l;int actions=subscriptionToolbar.getChildCount()-2;
            int actionWidth=Math.min(dp(30),width/Math.max(12,actions*2));
            int max=Math.max(0,Math.min(width/2,width-actions*actionWidth-dp(3)));
            if(providerStatus.getMaxWidth()!=max)providerStatus.setMaxWidth(max);
            for(int i=2;i<subscriptionToolbar.getChildCount();i++){View child=subscriptionToolbar.getChildAt(i);if(child.getLayoutParams().width!=actionWidth){child.getLayoutParams().width=actionWidth;child.requestLayout();}}
        });
        subscriptionToolbar.setVisibility(View.GONE);root.addView(subscriptionToolbar,-1,-2);

        servers = new ListView(this);
        servers.setDivider(null);
        // The scrolling header contains an EditText. Blocking descendant focus
        // prevents the search field from accepting input or opening the IME.
        servers.setItemsCanFocus(true);
        servers.setDescendantFocusability(ViewGroup.FOCUS_AFTER_DESCENDANTS);
        servers.setVerticalScrollBarEnabled(true);
        servers.setOnScrollListener(new android.widget.AbsListView.OnScrollListener(){
            public void onScrollStateChanged(android.widget.AbsListView view,int state){
                userListScrolling=state!=SCROLL_STATE_IDLE;
                if(userListScrolling||lastUserInteraction>0)markScanInteraction();
            }
            public void onScroll(android.widget.AbsListView view,int first,int visible,int total){}
        });
        servers.setSelector(android.R.color.transparent);
        servers.addHeaderView(header(), null, false);
        adapter = new ServerList();
        servers.setAdapter(adapter);
        servers.setOnItemClickListener((parent, view, position, id) -> {
            if(position>0) adapter.activate(position-1);
        });
        servers.setOnItemLongClickListener((parent,view,position,id)->{
            if(position>0 && position-1<adapter.getCount()) {
                Profile item=adapter.getItem(position-1);
                if(item!=null) toggleExportSelection(item);
            }
            return true;
        });
        LinearLayout serverPane=box(true);
        announcementBanner=box(true);announcementBanner.setTag("subscription-announcement");announcementBanner.setPadding(dp(12),dp(6),dp(8),dp(6));announcementBanner.setBackground(shape(PANEL,14,EDGE));announcementBanner.setVisibility(View.GONE);serverPane.addView(announcementBanner,-1,-2);
        selectionBar=box(false);
        selectionBar.setTag("server-selection-bar");
        selectionBar.setBackground(shape(SELECTED,16,EDGE));
        selectionBar.setPadding(dp(10),dp(3),dp(4),dp(3));
        selectionCount=text("",15,INK,true);
        selectionCount.setTag("server-selection-count");flex(selectionBar,selectionCount);
        selectionActions=button("Действия ▾",MINT,PANEL);
        selectionActions.setTag("server-selection-actions");
        selectionActions.setContentDescription("Действия с выбранными серверами");
        selectionActions.setOnClickListener(v->showSelectionActions());
        selectionBar.addView(selectionActions,-2,dp(44));
        Button cancelSelection=button("×",INK,SELECTED);
        cancelSelection.setTextSize(23);cancelSelection.setPadding(0,0,0,0);
        cancelSelection.setTag("cancel-server-selection");
        cancelSelection.setContentDescription("Отменить выбор серверов");
        cancelSelection.setOnClickListener(v->clearExportSelection());
        selectionBar.addView(cancelSelection,dp(44),dp(44));
        selectionBar.setVisibility(View.GONE);
        serverPane.addView(selectionBar,-1,-2);
        serverDragHost=new FrameLayout(this);
        serverDragHost.setClipChildren(true);
        serverDragHost.addView(servers,new FrameLayout.LayoutParams(-1,-1));
        serverPane.addView(serverDragHost,new LinearLayout.LayoutParams(-1,0,1));

        pageBar=box(false);
        pagePrev=button("‹",BLUE,PANEL);pageNext=button("›",BLUE,PANEL);
        pageLabel=text("",13,MUTED,true);pageLabel.setGravity(Gravity.CENTER);
        pagePrev.setContentDescription("Предыдущая страница");pageNext.setContentDescription("Следующая страница");
        pagePrev.setOnClickListener(v->{if(serverPage>0){if(draggedProfile!=null)finishProfileDrag(false);serverPage--;adapter.renderPage();servers.setSelection(0);}});
        pageNext.setOnClickListener(v->{if(draggedProfile!=null)finishProfileDrag(false);serverPage++;adapter.renderPage();servers.setSelection(0);});
        pageBar.addView(pagePrev,dp(48),dp(42));flex(pageBar,pageLabel);pageBar.addView(pageNext,dp(48),dp(42));
        pageBar.setVisibility(View.GONE);serverPane.addView(pageBar,-1,-2);
        LinearLayout dock = box(true);
        dock.setPadding(0, dp(10), 0, 0);
        summary = text("", 14, INK, true);
        report = text("", 13, MUTED, false);
        report.setSingleLine(false);
        report.setMaxLines(4);report.setMinLines(1);
        report.setLineSpacing(dp(2),1f);
        summary.setVisibility(View.GONE);report.setVisibility(View.GONE);
        dock.addView(summary,-1,-2);
        dock.addView(report,-1,-2);
        scanProgressBar=new ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);
        scanProgressBar.setTag("server-scan-progress");
        android.graphics.drawable.ClipDrawable progressFill=new android.graphics.drawable.ClipDrawable(shape(MINT,3,0),Gravity.START,android.graphics.drawable.ClipDrawable.HORIZONTAL);
        android.graphics.drawable.LayerDrawable progressTrack=new android.graphics.drawable.LayerDrawable(new android.graphics.drawable.Drawable[]{shape(EDGE,3,0),progressFill});
        progressTrack.setId(0,android.R.id.background);progressTrack.setId(1,android.R.id.progress);
        scanProgressBar.setProgressDrawable(progressTrack);scanProgressBar.setIndeterminate(false);scanProgressBar.setMax(1000);
        scanProgressBar.setVisibility(View.GONE);
        LinearLayout.LayoutParams progressParams=new LinearLayout.LayoutParams(-1,dp(3));progressParams.topMargin=dp(5);progressParams.bottomMargin=dp(5);dock.addView(scanProgressBar,progressParams);
        LinearLayout listActions = box(false);
        scan = button("Проверить все", BLUE, PANEL);
        scan.setOnClickListener(v -> { if (app.state == State.SCANNING) disconnect(); else showScan(); });
        listActions.setTag("server-action-row");
        scan.setTag("server-scan");scan.setSingleLine(true);scan.setPadding(dp(6),dp(6),dp(6),dp(6));
        scan.setAutoSizeTextTypeUniformWithConfiguration(10,14,1,android.util.TypedValue.COMPLEX_UNIT_SP);
        listActions.addView(scan,new LinearLayout.LayoutParams(0,dp(44),1));
        stop = button("Отключить VPN", palette.onAccent, MINT);
        stop.setOnClickListener(v -> {
            if(app.systemAlwaysOn){openVpnSettings();return;}
            if(app.state==State.ACTIVE || app.state==State.STARTING || app.state==State.SWITCHING) {
                scanAfterStop=false; scanPending=false;
                disconnect();
            }
        });
        stop.setTag("server-vpn-stop");stop.setSingleLine(true);stop.setPadding(dp(6),dp(6),dp(6),dp(6));
        stop.setAutoSizeTextTypeUniformWithConfiguration(10,14,1,android.util.TypedValue.COMPLEX_UNIT_SP);
        LinearLayout.LayoutParams stopParams=new LinearLayout.LayoutParams(0,dp(44),1);stopParams.setMarginStart(dp(8));
        listActions.addView(stop,stopParams);dock.addView(listActions,-1,dp(46));
        serverPane.addView(dock);serverScreen=serverPane;
        ScrollView hs=new ScrollView(this);hs.setFillViewport(false);hs.setClipToPadding(false);hs.setVerticalScrollBarEnabled(false);hs.addView(homeSection,new ScrollView.LayoutParams(-1,-2));homeScreen=hs;
        homeScreen.setTag("screen-home");serverScreen.setTag("screen-servers");
        routingScreen=box(true);routingScreen.setTag("screen-routing");
        settingsScreen=buildSettingsHome();settingsScreen.setTag("screen-settings");
        screens=new FrameLayout(this);screens.addView(homeScreen,new FrameLayout.LayoutParams(-1,-1));screens.addView(serverScreen,new FrameLayout.LayoutParams(-1,-1));screens.addView(routingScreen,new FrameLayout.LayoutParams(-1,-1));screens.addView(settingsScreen,new FrameLayout.LayoutParams(-1,-1));
        udpNotice=text("VPN используется только для UDP-трафика. TCP проходит через ByeDPI.",14,0xffffffff,false);
        udpNotice.setSingleLine(false);udpNotice.setPadding(dp(14),dp(10),dp(14),dp(10));
        udpNotice.setBackground(shape(0xff555555,12,0));
        udpNotice.setVisibility(View.GONE);
        FrameLayout.LayoutParams noticeParams=new FrameLayout.LayoutParams(-1,-2,Gravity.BOTTOM);
        noticeParams.setMargins(dp(6),0,dp(6),dp(8));screens.addView(udpNotice,noticeParams);
        root.addView(screens,new LinearLayout.LayoutParams(-1,0,1));
        LinearLayout nav=box(false);nav.setBackground(shape(PANEL,18,EDGE));nav.setPadding(dp(5),dp(3),dp(5),dp(3));
        navHome=button("",MINT,SELECTED);navServers=button("",INK,PANEL);navRouting=button("",INK,PANEL);navSettings=button("",INK,PANEL);
        navHome.setContentDescription("Главная");navServers.setContentDescription("Серверы");navRouting.setContentDescription("Маршрутизация");navSettings.setContentDescription("Настройки");
        for(Button b:new Button[]{navHome,navServers,navRouting,navSettings}){b.setTextSize(11);b.setPadding(dp(2),0,dp(2),0);b.setGravity(Gravity.CENTER);b.setIncludeFontPadding(false);b.setMinHeight(0);b.setMinimumHeight(0);}
        navHome.setTag("nav-home");navServers.setTag("nav-servers");navSettings.setTag("nav-settings");
        navHome.setOnClickListener(v->showScreen(0));
        navServers.setOnClickListener(v->showScreen(1));
        navRouting.setTag("nav-routing");navRouting.setOnClickListener(v->showScreen(3));navSettings.setOnClickListener(v->showScreen(2));
        for(Button b:new Button[]{navHome,navServers,navRouting,navSettings})nav.addView(b,new LinearLayout.LayoutParams(0,-1,1));
        LinearLayout.LayoutParams navParams=new LinearLayout.LayoutParams(-1,dp(48));navParams.topMargin=dp(8);root.addView(nav,navParams);
        setContentView(root);showScreen(screen);
    }

    private void showScreen(int page){
        int next=IglaUiPolicy.screen(page);
        boolean routingAvailable=routingVisible();
        navRouting.setVisibility(routingAvailable?View.VISIBLE:View.GONE);
        if(next==3&&!routingAvailable)next=0;
        if(next==1&&!serverListAvailable())next=0;
        navServers.setVisibility(ConnectionMode.noVpnEnabled(this)?View.GONE:View.VISIBLE);
        navServers.setEnabled(serverListAvailable());
        navServers.setAlpha(navServers.isEnabled()?1f:.45f);
        refreshHomeProfileSelectors();
        if(screen==1&&next!=1){
            if(filter!=null&&filter.hasFocus()){
                android.view.inputmethod.InputMethodManager ime=getSystemService(android.view.inputmethod.InputMethodManager.class);
                if(ime!=null)ime.hideSoftInputFromWindow(filter.getWindowToken(),0);
                filter.clearFocus();
            }
            clearExportSelection();
        }
        screen=next;
        subscriptionToolbar.setVisibility(screen==1?View.VISIBLE:View.GONE);
        homeScreen.setVisibility(screen==0?View.VISIBLE:View.GONE);serverScreen.setVisibility(screen==1?View.VISIBLE:View.GONE);settingsScreen.setVisibility(screen==2?View.VISIBLE:View.GONE);routingScreen.setVisibility(screen==3?View.VISIBLE:View.GONE);
        Button[] buttons={navHome,navServers,navSettings,navRouting};
        int[] icons={R.drawable.ic_nav_home,R.drawable.ic_nav_servers,R.drawable.ic_nav_settings,R.drawable.ic_nav_routing};
        for(int i=0;i<buttons.length;i++){
            Button b=buttons[i];int color=i==screen?MINT:INK;
            android.graphics.drawable.Drawable icon=getDrawable(icons[i]).mutate();icon.setTint(color);
            android.graphics.drawable.LayerDrawable centered=new android.graphics.drawable.LayerDrawable(new android.graphics.drawable.Drawable[]{shape(i==screen?SELECTED:PANEL,14,0),icon});
            centered.setLayerGravity(1,Gravity.CENTER);centered.setLayerWidth(1,dp(24));centered.setLayerHeight(1,dp(24));
            b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x405588aa),centered,null));b.setSelected(i==screen);
        }
        if(screen==1&&displayed!=null){lastScanFocus="";render();}
        if(screen==3)renderRoutingScreen();
        if(screen==2)renderModeSettings((LinearLayout)settingsScreen);
    }
    @Override public void onBackPressed(){
        if(screen==1&&exportSelection.active()){clearExportSelection();return;}
        if(screen!=0){showScreen(0);return;}
        super.onBackPressed();
    }

    private int routingTab=0;
    private final java.util.Set<String> routingSelection=new java.util.LinkedHashSet<>();
    private String routingQuery="";
    private final java.util.Set<String> routingExpanded=new java.util.HashSet<>();
    private boolean routingExpandedLoaded;
    private String routingGroupScope="";
    private boolean routeExpanded(String key){return !routingQuery.isEmpty()||routingExpanded.contains(routingGroupScope+key);}
    private void toggleRouteFolder(String key){
        String scoped=routingGroupScope+key;
        if(!routingExpanded.add(scoped))routingExpanded.remove(scoped);
        getPreferences(MODE_PRIVATE).edit().putStringSet("routing_folders_v1",new java.util.HashSet<>(routingExpanded)).apply();
    }
    private boolean routingEditable(){
        if(!canEditRoutingNow()){
            importNotice("Завершите проверки или отключите системный VPN для изменения правил");return false;
        }
        return true;
    }
    private boolean canEditRoutingNow(){
        return canChangeMode()&&!app.speedChecking&&byeDpiScanner==null&&(app.state==State.IDLE||app.state==State.ACTIVE);
    }
    private void routingChanged(){
        routingSelection.clear();updateRoutingNavigation();if(screen==3)renderRoutingScreen();render();
        if(modeReconnectPending())reconnectMode();
    }
    private void routeError(Exception e){
        importNotice(e.getMessage()==null?"Не удалось сохранить правила":e.getMessage());
    }
    private Button routingButton(String label,Runnable onClick){
        Button b=button(label,INK,PANEL);b.setSingleLine(true);b.setEllipsize(TextUtils.TruncateAt.END);
        b.setOnClickListener(v->onClick.run());return b;
    }
    private TextView routeNote(String value){
        TextView t=text(value,13,MUTED,false);t.setSingleLine(false);t.setEllipsize(null);return t;
    }
    private LinearLayout routeCard(LinearLayout parent){
        LinearLayout card=box(true);card.setPadding(dp(12),dp(12),dp(12),dp(12));
        card.setBackground(shape(PANEL,16,EDGE));
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.bottomMargin=dp(8);parent.addView(card,lp);return card;
    }
    private int routeTint(RoutingSettings.Action action){
        return action==RoutingSettings.Action.PROXY?MINT:action==RoutingSettings.Action.BYEDPI?PEACH:
            action==RoutingSettings.Action.DIRECT?BLUE:palette.light?0xffa42336:0xffff9ba8;
    }
    private TextView routePill(String label,int color){
        TextView t=text(label,12,color,true);t.setGravity(Gravity.CENTER);
        t.setPadding(dp(8),dp(4),dp(8),dp(4));t.setBackground(shape(BG,10,EDGE));return t;
    }
    private void routeHeading(LinearLayout parent,String label,String badge,int color){
        LinearLayout header=box(false);TextView name=text(label,16,INK,true);name.setSingleLine(false);flex(header,name);
        if(!badge.isEmpty())header.addView(routePill(badge,color),-2,-2);
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.bottomMargin=dp(6);parent.addView(header,lp);
    }
    private void routeSpace(LinearLayout parent,View child){
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.topMargin=dp(6);parent.addView(child,lp);
    }
    private AlertDialog showRouteDialog(AlertDialog.Builder builder){
        AlertDialog dialog=builder.create();dialog.show();styleRouteDialog(dialog);return dialog;
    }
    private void styleRouteDialog(AlertDialog dialog){
        Window window=dialog.getWindow();
        if(window!=null)window.setBackgroundDrawable(new android.graphics.drawable.InsetDrawable(shape(BG,22,EDGE),dp(12)));
        for(int which:new int[]{AlertDialog.BUTTON_POSITIVE,AlertDialog.BUTTON_NEGATIVE,AlertDialog.BUTTON_NEUTRAL}){
            Button b=dialog.getButton(which);if(b!=null){b.setAllCaps(false);b.setTextColor(which==AlertDialog.BUTTON_NEGATIVE?INK:MINT);}
        }
        ListView list=dialog.getListView();if(list!=null){list.setDivider(null);list.setDividerHeight(dp(2));}
    }
    private void renderRoutingScreen(){
        LinearLayout root=(LinearLayout)routingScreen;root.removeAllViews();
        routingProfileSelectors=null;routingProfileUse=null;
        if(!BuildConfig.SINGLE_APK_TUN){root.addView(text("Маршрутизация недоступна в этой сборке",14,MUTED,false));return;}
        SettingsRepository repo=new SettingsRepository(this);
        final RoutingSettings r;
        try{r=repo.routing();}catch(Exception e){root.addView(text("Не удалось прочитать правила",14,PEACH,false));return;}
        TextView heading=text("Маршрутизация",24,INK,true);heading.setPadding(0,0,0,dp(10));root.addView(heading);
        String[] tabs={"","VPN","ByeDPI","Direct","Бан","UDP Трафик"};
        if(r.mode==RoutingSettings.Mode.GLOBAL||r.mode==RoutingSettings.Mode.NO_VPN)routingTab=0;
        else {
            if(routingTab==0)routingTab=1;
            if(RoutingPresetEditor.editable(r.mode)){
                LinearLayout fallback=box(false);fallback.setGravity(Gravity.CENTER_VERTICAL);
                flex(fallback,routeNote("Остальной трафик"));
                fallback.addView(routingButton(routeLabel(r.fallback())+"  ▾",()->{
                    if(!routingEditable())return;
                    RoutingSettings.Action[] targets={RoutingSettings.Action.PROXY,RoutingSettings.Action.BYEDPI,RoutingSettings.Action.DIRECT,RoutingSettings.Action.BLOCK};
                    String[] labels=java.util.Arrays.stream(targets).map(this::routeLabel).toArray(String[]::new);
                    showRouteDialog(new AlertDialog.Builder(this).setTitle("Остальной трафик").setSingleChoiceItems(labels,java.util.Arrays.asList(targets).indexOf(r.fallback()),(d,n)->{
                        d.dismiss();if(targets[n]!=r.fallback()&&routingEditable()){try{if(!repo.routing().serialize().equals(r.serialize()))throw new IllegalStateException("Правила изменились");repo.saveRouting(RoutingPresetEditor.change(r,RoutingPresetEditor.entries(r),targets[n]));routingChanged();}catch(Exception e){routeError(e);}}
                    }).setNegativeButton("Отмена",null));
                }),-2,-2);routeSpace(root,fallback);
            }
            HorizontalScrollView scroll=new HorizontalScrollView(this);scroll.setHorizontalScrollBarEnabled(false);
            LinearLayout tabRow=box(false);
            if(r.mode==RoutingSettings.Mode.WHITELIST)tabs[1]="Relay";
            for(int i=1;i<tabs.length;i++){
                final int tab=i;Button b=button(tabs[i],i==routingTab?palette.onAccent:INK,i==routingTab?MINT:PANEL);
                b.setSingleLine(true);b.setEllipsize(TextUtils.TruncateAt.END);
                b.setOnClickListener(v->{routingTab=tab;routingSelection.clear();routingQuery="";renderRoutingScreen();});
                LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-2,-2);lp.setMarginEnd(dp(4));tabRow.addView(b,lp);
            }
            scroll.addView(tabRow);routeSpace(root,scroll);
            View tabGap=new View(this);root.addView(tabGap,new LinearLayout.LayoutParams(-1,dp(6)));
            scroll.post(()->{if(routingTab>0&&routingTab-1<tabRow.getChildCount()){View selected=tabRow.getChildAt(routingTab-1);scroll.smoothScrollTo(Math.max(0,selected.getLeft()-dp(12)),0);}});
        }
        if(routingTab==0)return;
        if(routingTab>=1&&routingTab<=3){
            final ProfileCatalog.Use use=routingTab==1?(r.mode==RoutingSettings.Mode.WHITELIST?ProfileCatalog.Use.WHITE:ProfileCatalog.Use.VPN):ProfileCatalog.Use.DIRECT;
            LinearLayout profiles=routeCard(root);
            routingProfileSelectors=profiles;routingProfileUse=use;
            addProfileSelectors(profiles,()->use);
            refreshProfileSelectors(profiles,use);
            if(routingTab!=1)profiles.addView(routeNote("Direct и ByeDPI используют общие профили. Общие параметры TUN задаёт основной транспорт."));
        }
        if(routingTab==2){
            if(!CountryByeDpi.country(r.mode).isEmpty())root.addView(routingButton("Поиск стратегий страны",()->showCountryByeDpi(r.mode)),-1,-2);
            TextView note=text("ByeDPI используется для правил с соответствующим выходом.",13,MUTED,false);note.setSingleLine(false);root.addView(note);
        }
        if(routingTab==5){
            android.content.SharedPreferences prefs=ByeDpiCatalog.prefs(this);
            root.addView(routingButton(ByeDpiUdpPolicy.read(prefs).label+"  ▾",()->{
                if(!routingEditable())return;
                ByeDpiUdpPolicy[] all=ByeDpiUdpPolicy.values();String[] labels=new String[all.length];
                for(int i=0;i<all.length;i++)labels[i]=all[i].label;
                showRouteDialog(new AlertDialog.Builder(this).setTitle("Остальной UDP").setSingleChoiceItems(labels,ByeDpiUdpPolicy.read(prefs).ordinal(),(d,i)->{
                    d.dismiss();if(!routingEditable())return;all[i].save(prefs);routingChanged();
                }).setNegativeButton("Отмена",null));
            }),-1,-2);
            TextView note=text("Исключения имеют приоритет над общей политикой UDP. DNS настраивается отдельно. Прежние режимы используют старую политику.",13,MUTED,false);note.setSingleLine(false);root.addView(note);
            root.addView(routingButton("Стратегия UDP: "+ByeDpiUdpStrategy.label(ByeDpiUdpStrategy.read(prefs))+"  ▾",()->{
                if(!routingEditable())return;
                String[] labels=new String[23];
                for(int i=0;i<labels.length;i++)labels[i]=ByeDpiUdpStrategy.label(i-2);
                showRouteDialog(new AlertDialog.Builder(this).setTitle("Стратегия локального UDP").setSingleChoiceItems(labels,ByeDpiUdpStrategy.read(prefs)+2,(d,i)->{
                    d.dismiss();if(!routingEditable())return;
                    ByeDpiUdpStrategy.save(prefs,i-2);routingChanged();
                }).setNegativeButton("Отмена",null));
            }),-1,-2);
            root.addView(text("Авто проверяет IPv4 STUN через локальный SOCKS до создания TUN. Только новая маршрутизация; поддержка других UDP-сервисов не гарантируется.",13,MUTED,false));
            root.addView(routingButton("Стратегии и проверка",this::showByeDpiLab),-1,-2);
            if(RoutingPresetEditor.editable(r.mode))root.addView(routingButton("Проверить UDP-ресурсы",this::showUdpRouteDiscovery),-1,-2);
        }
        if(!RoutingPresetEditor.editable(r.mode)){
            root.addView(routingButton("Редактировать прежние правила",()->{android.app.Dialog d=showRouting();if(d!=null)d.setOnDismissListener(v->{renderRoutingScreen();render();});}),-1,-2);
            return;
        }
        if(!routingExpandedLoaded){
            routingExpanded.addAll(getPreferences(MODE_PRIVATE).getStringSet("routing_folders_v1",Collections.emptySet()));
            routingExpandedLoaded=true;
        }
        routingGroupScope=r.mode.name()+":"+routingTab+":";
        final boolean udpTab=routingTab==5;
        final List<RoutingSettings.Rule> all=udpTab?new ArrayList<>(r.udpRules):RoutingPresetEditor.entries(r);
        final RoutingSettings.Action action=routingTab==1?RoutingSettings.Action.PROXY:routingTab==2?RoutingSettings.Action.BYEDPI:routingTab==4?RoutingSettings.Action.BLOCK:RoutingSettings.Action.DIRECT;
        final boolean blockedTab=routingTab==4;
        Button add=button("+",palette.onAccent,MINT);
        add.setTextSize(24);add.setPadding(0,0,0,0);add.setIncludeFontPadding(false);add.setGravity(Gravity.CENTER);add.setContentDescription(udpTab?"Добавить исключение UDP":"Добавить правило");
        if(udpTab){
            add.setOnClickListener(v->{
                if(!routingEditable())return;
                RoutingSettings.Action[] targets={RoutingSettings.Action.PROXY,RoutingSettings.Action.BYEDPI,RoutingSettings.Action.DIRECT,RoutingSettings.Action.BLOCK};
                String[] labels=java.util.Arrays.stream(targets).map(this::routeLabel).toArray(String[]::new);
                showRouteDialog(new AlertDialog.Builder(this).setTitle("Маршрут UDP").setItems(labels,(d,i)->addRouteRule(repo,r,all,targets[i])).setNegativeButton("Отмена",null));
            });
        }else {
            add.setOnClickListener(v->addRouteRule(repo,r,all,action));
        }
        EditText search=field("Поиск правил");search.setText(routingQuery);
        LinearLayout searchRow=box(false);searchRow.setGravity(Gravity.CENTER_VERTICAL);
        searchRow.addView(search,new LinearLayout.LayoutParams(0,-2,1));
        LinearLayout.LayoutParams addParams=new LinearLayout.LayoutParams(dp(44),dp(44));addParams.setMarginStart(dp(8));searchRow.addView(add,addParams);routeSpace(root,searchRow);
        View searchGap=new View(this);root.addView(searchGap,new LinearLayout.LayoutParams(-1,dp(6)));
        TextView count=routeNote("");count.setPadding(dp(4),dp(6),0,dp(4));root.addView(count,-1,-2);
        LinearLayout bulk=box(false);root.addView(bulk,-1,-2);
        ListView list=new ListView(this);list.setDivider(null);list.setDividerHeight(dp(6));list.setClipToPadding(false);
        root.addView(list,new LinearLayout.LayoutParams(-1,0,1));
        List<RoutingSettings.Rule> visible=new ArrayList<>();
        List<RouteRow> rows=new ArrayList<>();
        Runnable toolbar=()->{
            bulk.removeAllViews();
            if(routingSelection.isEmpty())return;
            flex(bulk,routingButton("Все",()->{for(RoutingSettings.Rule x:visible)routingSelection.add(RoutingPresetEditor.id(x));renderRoutingScreen();}));
            flex(bulk,routingButton("Действия ("+routingSelection.size()+")",()->routeActions(repo,r,all,new java.util.LinkedHashSet<>(routingSelection),"Выбранные правила")));
            flex(bulk,routingButton("×",()->{routingSelection.clear();renderRoutingScreen();}));
        };
        BaseAdapter adapter=new BaseAdapter(){
            public int getCount(){return rows.size();}
            public Object getItem(int pos){return rows.get(pos);}
            public long getItemId(int pos){return pos;}
            public View getView(int pos,View convert,ViewGroup parent){
                RouteRow entry=rows.get(pos);RoutingSettings.Rule item=entry.members.get(0);
                java.util.Set<String> ids=routeIds(entry.members);
                LinearLayout row=box(false);row.setPadding(dp(10+entry.depth*10),dp(5),dp(4),dp(5));
                row.setMinimumHeight(dp(60));row.setBackground(shape(routingSelection.containsAll(ids)?SELECTED:PANEL,14,EDGE));
                if(!routingSelection.isEmpty()){
                    CheckBox c=new CheckBox(MainActivity.this);palette.check(c);c.setChecked(routingSelection.containsAll(ids));c.setContentDescription(entry.title);
                    c.setOnClickListener(v->{if(c.isChecked())routingSelection.addAll(ids);else routingSelection.removeAll(ids);notifyDataSetChanged();toolbar.run();});row.addView(c);
                }
                String pkg=entry.group?RoutingResourceGroups.packageFor(entry.title):item.kind==RoutingSettings.Kind.APP?item.value:"";
                if(!pkg.isEmpty())addRoutingAppIcon(row,pkg);
                else if(entry.group){
                    TextView folder=routePill(routeExpanded(entry.key)?"▾":"▸",MINT);
                    folder.setContentDescription(routeExpanded(entry.key)?"Свёрнуть папку":"Развернуть папку");
                    LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(dp(28),dp(32));lp.setMarginEnd(dp(8));row.addView(folder,lp);
                }
                LinearLayout title=box(true);TextView name=text(entry.title,15,INK,entry.group);
                title.addView(name,-1,-2);
                String detail=entry.group?entry.members.size()+" правил":item.kind==RoutingSettings.Kind.APP?item.value:
                    item.kind==RoutingSettings.Kind.DOMAIN?"Домен и поддомены":item.kind==RoutingSettings.Kind.EXACT?"Точный домен":item.kind.name();
                if(!entry.group&&!item.strategy.isEmpty())detail+=" · "+routeStrategyLabel(item.strategy);
                title.addView(text(detail,12,MUTED,false),-1,-2);title.setPadding(0,dp(4),0,dp(4));flex(row,title);
                if(!entry.group&&item.kind==RoutingSettings.Kind.APP)row.addView(routePill("App",BLUE),-2,-2);
                if(udpTab){boolean mixed=entry.members.stream().anyMatch(rule->rule.action!=item.action);
                    row.addView(routePill(mixed?"Разные":routeLabel(item.action),mixed?MUTED:routeTint(item.action)),-2,-2);}

                View.OnLongClickListener longPress=v->{routingSelection.addAll(ids);notifyDataSetChanged();toolbar.run();return true;};
                title.setOnLongClickListener(longPress);row.setOnLongClickListener(longPress);
                View.OnClickListener open=v->{
                    if(!routingSelection.isEmpty()){if(routingSelection.containsAll(ids))routingSelection.removeAll(ids);else routingSelection.addAll(ids);notifyDataSetChanged();toolbar.run();}
                    else if(entry.group){if(routingQuery.isEmpty()){toggleRouteFolder(entry.key);rebuildRouteRows(visible,rows);notifyDataSetChanged();}}
                    else routeActions(repo,r,all,ids,entry.title);
                };
                title.setOnClickListener(open);row.setOnClickListener(open);
                Button menu=routingButton("⋯",()->routeActions(repo,r,all,ids,entry.title));menu.setContentDescription("Действия: "+entry.title);row.addView(menu,dp(42),dp(42));
                return row;
            }
        };
        list.setAdapter(adapter);
        Runnable filter=()->{
            visible.clear();String query=routingQuery.toLowerCase(Locale.ROOT);
            List<RoutingSettings.Rule> category=new ArrayList<>();
            for(RoutingSettings.Rule rule:all)if(udpTab||rule.action==action)category.add(rule);
            java.util.Set<String> matchingGroups=new java.util.HashSet<>();
            for(RoutingSettings.Rule rule:category)if(routeMatches(rule,query)){
                String group=RoutingResourceGroups.group(rule);if(!group.isEmpty())matchingGroups.add(group);
            }
            for(RoutingSettings.Rule rule:category)if(routeMatches(rule,query)||matchingGroups.contains(RoutingResourceGroups.group(rule)))visible.add(rule);
            routingSelection.retainAll(routeIds(visible));
            count.setText(visible.isEmpty()?(query.isEmpty()?"Нет правил. Добавьте первое правило.":"Ничего не найдено"):"Правил: "+visible.size()+(query.isEmpty()?"":" из "+category.size()));
            rebuildRouteRows(visible,rows);adapter.notifyDataSetChanged();toolbar.run();
        };
        search.addTextChangedListener(new TextWatcher(){
            public void beforeTextChanged(CharSequence s,int start,int count,int after){}
            public void onTextChanged(CharSequence s,int start,int before,int count){routingQuery=s.toString();filter.run();}
            public void afterTextChanged(Editable e){}
        });filter.run();
    }
    private boolean routingVisible(){
        if(!BuildConfig.SINGLE_APK_TUN)return false;
        try{RoutingSettings.Mode mode=new SettingsRepository(this).routingMode();return mode!=RoutingSettings.Mode.GLOBAL&&mode!=RoutingSettings.Mode.NO_VPN;}catch(Exception e){return true;}
    }
    private void updateRoutingNavigation(){
        if(homeRoutingPreset!=null){
            homeRoutingPreset.setVisibility(BuildConfig.SINGLE_APK_TUN?View.VISIBLE:View.GONE);
            try{ProfileCatalog c=new ProfileCatalog(this);String active=c.activeRoutingId();
                homeRoutingPreset.setText((active.isEmpty()?RoutingPresetEditor.label(new SettingsRepository(this).routing().mode):c.routingLabel(active))+"  ▾");}catch(Exception e){homeRoutingPreset.setText("Пресет маршрутизации  ▾");}
            homeRoutingPreset.setEnabled(canEditRoutingNow());
        }
        if(navRouting!=null){boolean visible=routingVisible();navRouting.setVisibility(visible?View.VISIBLE:View.GONE);if(!visible&&screen==3)showScreen(0);}
    }
    private void chooseHomeRoutingPreset(){
        if(!routingEditable())return;
        SettingsRepository repo=new SettingsRepository(this);
        try{RoutingSettings r=repo.routing();

                if(!routingEditable())return;
                RoutingSettings.Mode[] modes=RoutingPresetEditor.MODES;
                String[] labels=new String[modes.length+1];int selected=-1;
                boolean named=!new ProfileCatalog(this).activeRoutingId().isEmpty();
                for(int i=0;i<modes.length;i++){labels[i]=RoutingPresetEditor.label(modes[i]);if(!named&&modes[i]==RoutingPresetEditor.key(r.mode))selected=i;}
                labels[modes.length]="Именованные пресеты…";if(named)selected=modes.length;
                showRouteDialog(new AlertDialog.Builder(this).setTitle("Пресет").setSingleChoiceItems(labels,selected,(d,i)->{
                    d.dismiss();if(!routingEditable())return;
                    if(i==modes.length)chooseNamedRouting(false);else selectRoutingPreset(repo,modes[i]);
                }).setNegativeButton("Отмена",null));
        }catch(Exception e){routeError(e);}
    }
    private void selectRoutingPreset(SettingsRepository repo,RoutingSettings.Mode mode){
        try{
            if(mode==RoutingPresetEditor.key(repo.routing().mode)&&new ProfileCatalog(this).activeRoutingId().isEmpty())return;
            if(CountryRouting.isPreset(mode)&&!repo.hasRoutingPreset(mode)){
                LinearLayout content=box(true);content.setPadding(dp(20),dp(8),dp(20),dp(8));
                CheckBox direct=new CheckBox(this);direct.setText("Остальной трафик через Direct");direct.setChecked(true);palette.check(direct);
                content.addView(direct,-1,-2);
                showRouteDialog(new AlertDialog.Builder(this).setTitle("Заблокированные в стране ресурсы").setView(content)
                    .setPositiveButton("VPN",(d,i)->applyRoutingPreset(repo,mode,RoutingSettings.Action.PROXY,direct.isChecked()))
                    .setNeutralButton("ByeDPI",(d,i)->applyRoutingPreset(repo,mode,RoutingSettings.Action.BYEDPI,direct.isChecked()))
                    .setNegativeButton("Отмена",null));
            }else applyRoutingPreset(repo,mode,RoutingSettings.Action.PROXY,true);
        }catch(Exception e){routeError(e);}
    }
    private void applyRoutingPreset(SettingsRepository repo,RoutingSettings.Mode mode,RoutingSettings.Action destination,boolean directFallback){
        if(!routingEditable())return;
        try{
            if(mode==RoutingSettings.Mode.NO_VPN){
                if(app.systemAlwaysOn||app.systemLockdown)throw new IllegalArgumentException("noVPN недоступен при Always-on / Lockdown");
                ProfileCatalog p=new ProfileCatalog(this);
                if(p.byeDpi(p.id(ProfileCatalog.Kind.TRANSPORT,ProfileCatalog.Use.DIRECT))&&!ByeDpiScanner.available(this))
                    throw new IllegalArgumentException("ByeDPI отсутствует в сборке");
            }
            if(mode!=RoutingSettings.Mode.NO_VPN&&mode!=RoutingSettings.Mode.WHITELIST&&modeReconnectPending()&&app.profiles.isEmpty())
                throw new IllegalArgumentException("Сначала отключите текущий сеанс и добавьте VPN-сервер");
            repo.selectRoutingPreset(mode,destination,directFallback?RoutingSettings.Action.DIRECT:RoutingSettings.Action.PROXY);routingQuery="";routingChanged();
        }
        catch(Exception e){routeError(e);}
    }
    private String routeLabel(RoutingSettings.Action action){
        return action==RoutingSettings.Action.PROXY?(ConnectionMode.whitelistEnabled(this)?"Relay":"VPN"):action==RoutingSettings.Action.BYEDPI?"ByeDPI":action==RoutingSettings.Action.DIRECT?"Direct":"Бан";
    }
    private void saveRouteEdit(SettingsRepository repo,RoutingSettings old,List<RoutingSettings.Rule> rules,RoutingSettings.Action fallback){
        if(!routingEditable())return;
        try{
            if(!repo.routing().serialize().equals(old.serialize()))throw new IllegalStateException("Правила изменились. Откройте список заново");
            repo.saveRouting(routingTab==5?old.withUdpRules(rules):RoutingPresetEditor.change(old,rules,fallback));routingChanged();
        }catch(Exception e){routeError(e);}
    }
    private static final class RouteRow{
        final String title,key;final List<RoutingSettings.Rule> members;final boolean group;final int depth;
        RouteRow(String title,String key,List<RoutingSettings.Rule> members,boolean group,int depth){
            this.title=title;this.key=key;this.members=members;this.group=group;this.depth=depth;
        }
    }
    private java.util.Set<String> routeIds(List<RoutingSettings.Rule> members){
        java.util.Set<String> ids=new java.util.LinkedHashSet<>();for(RoutingSettings.Rule rule:members)ids.add(RoutingPresetEditor.id(rule));return ids;
    }
    private String routingAppName(String pkg){
        try{return getPackageManager().getApplicationLabel(getPackageManager().getApplicationInfo(pkg,0)).toString();}
        catch(PackageManager.NameNotFoundException missing){return pkg;}
    }
    private void addRoutingAppIcon(LinearLayout row,String pkg){
        ImageView icon=new ImageView(this);
        try{icon.setImageDrawable(getPackageManager().getApplicationIcon(pkg));}
        catch(PackageManager.NameNotFoundException missing){icon.setImageDrawable(getPackageManager().getDefaultActivityIcon());}
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(dp(28),dp(28));lp.setMarginEnd(dp(8));row.addView(icon,lp);
    }
    private boolean routeMatches(RoutingSettings.Rule rule,String query){
        return rule.value.toLowerCase(Locale.ROOT).contains(query)||rule.kind.name().toLowerCase(Locale.ROOT).contains(query)
            ||RoutingResourceGroups.group(rule).toLowerCase(Locale.ROOT).contains(query)
            ||rule.kind==RoutingSettings.Kind.APP&&routingAppName(rule.value).toLowerCase(Locale.ROOT).contains(query);
    }
    private boolean isUrlRule(RoutingSettings.Rule rule){
        return rule.kind==RoutingSettings.Kind.DOMAIN||rule.kind==RoutingSettings.Kind.EXACT;
    }
    private RouteRow routeLeaf(RoutingSettings.Rule rule,int depth){
        String title=rule.kind==RoutingSettings.Kind.APP?routingAppName(rule.value):rule.value;
        return new RouteRow(title,"",Collections.singletonList(rule),false,depth);
    }
    private void rebuildRouteRows(List<RoutingSettings.Rule> visible,List<RouteRow> rows){
        rows.clear();
        List<RoutingSettings.Rule> apps=new ArrayList<>(),urls=new ArrayList<>(),ips=new ArrayList<>(),other=new ArrayList<>();
        for(RoutingSettings.Rule rule:visible){
            if(rule.kind==RoutingSettings.Kind.APP)apps.add(rule);
            else if(isUrlRule(rule))urls.add(rule);
            else if(rule.kind==RoutingSettings.Kind.IP||rule.kind==RoutingSettings.Kind.IP_PORT)ips.add(rule);
            else other.add(rule);
        }
        if(!apps.isEmpty()){
            rows.add(new RouteRow("Приложения","apps",apps,true,0));
            if(routeExpanded("apps"))for(RoutingSettings.Rule rule:apps)rows.add(routeLeaf(rule,1));
        }
        if(!urls.isEmpty()){
            rows.add(new RouteRow("URL и домены","domains",urls,true,0));
            if(routeExpanded("domains")){
                java.util.Map<String,List<RoutingSettings.Rule>> groups=new java.util.LinkedHashMap<>();
                for(RoutingSettings.Rule rule:urls){
                    String name=RoutingResourceGroups.group(rule);
                    if(!name.isEmpty())groups.computeIfAbsent(name,k->new ArrayList<>()).add(rule);
                }
                java.util.Set<String> emitted=new java.util.HashSet<>();
                for(RoutingSettings.Rule rule:urls){
                    String name=RoutingResourceGroups.group(rule);
                    if(name.isEmpty()){rows.add(routeLeaf(rule,1));continue;}
                    if(!emitted.add(name))continue;
                    String key="domains/"+name;
                    List<RoutingSettings.Rule> members=groups.get(name);
                    rows.add(new RouteRow(name,key,members,true,1));
                    if(routeExpanded(key))for(RoutingSettings.Rule member:members)rows.add(routeLeaf(member,2));
                }
            }
        }
        if(!ips.isEmpty()){
            rows.add(new RouteRow("IP-адреса и подсети","ips",ips,true,0));
            if(routeExpanded("ips"))for(RoutingSettings.Rule rule:ips)rows.add(routeLeaf(rule,1));
        }
        for(RoutingSettings.Rule rule:other)rows.add(routeLeaf(rule,0));
    }
    private void routeActions(SettingsRepository repo,RoutingSettings r,List<RoutingSettings.Rule> all,java.util.Set<String> ids,String title){
        if(!routingEditable()||ids.isEmpty())return;
        List<String> labels=new ArrayList<>();List<Runnable> actions=new ArrayList<>();
        for(RoutingSettings.Action dst:new RoutingSettings.Action[]{RoutingSettings.Action.PROXY,RoutingSettings.Action.BYEDPI,RoutingSettings.Action.DIRECT,RoutingSettings.Action.BLOCK}){
            if(all.stream().noneMatch(rule->ids.contains(RoutingPresetEditor.id(rule))&&rule.action!=dst))continue;
            labels.add("Перенести в "+routeLabel(dst));actions.add(()->{
                List<RoutingSettings.Rule> updated=new ArrayList<>();
                for(RoutingSettings.Rule rule:all)updated.add(ids.contains(RoutingPresetEditor.id(rule))&&rule.action!=dst?new RoutingSettings.Rule(dst,rule.kind,rule.value):rule);
                saveRouteEdit(repo,r,updated,null);
            });
        }
        List<RoutingSettings.Rule> selected=new ArrayList<>();for(RoutingSettings.Rule rule:all)if(ids.contains(RoutingPresetEditor.id(rule)))selected.add(rule);
        if(!selected.isEmpty()&&selected.stream().allMatch(rule->rule.action==RoutingSettings.Action.BYEDPI)){
            labels.add("Стратегия");actions.add(()->chooseRuleStrategy(repo,r,all,selected.get(0),ids));
        }
        labels.add("Удалить");actions.add(()->deleteRouteRules(repo,r,all,ids));
        showRouteDialog(new AlertDialog.Builder(this).setTitle(title).setItems(labels.toArray(new String[0]),(d,n)->actions.get(n).run()).setNegativeButton("Отмена",null));
    }
    private String routeStrategyLabel(String value){
        if(value.isEmpty())return "По умолчанию";
        return value.startsWith("tcp:")?ByeDpiPresets.title(value.substring(4)):ByeDpiUdpStrategy.label(Integer.parseInt(value.substring(4)));
    }
    private void chooseRuleStrategy(SettingsRepository repo,RoutingSettings r,List<RoutingSettings.Rule> all,RoutingSettings.Rule item,java.util.Set<String> ids){
        if(!routingEditable())return;
        List<String> keys=new ArrayList<>(),labels=new ArrayList<>();keys.add("");labels.add("По умолчанию");
        try{
            if(routingTab==5){for(int n=0;n<=20;n++){keys.add("udp:"+n);labels.add(ByeDpiUdpStrategy.label(n));}}
            else for(ByeDpiPresets.Entry entry:ByeDpiPresets.entries(ByeDpiCatalog.prefs(this))){
                if(entry.strategy==null)continue;
                String key="tcp:"+entry.key();
                try{new RoutingSettings.Rule(item.action,item.kind,item.value,key);}catch(IllegalArgumentException unavailable){continue;}
                keys.add(key);labels.add(entry.name);
            }
        }catch(Exception e){routeError(e);return;}
        showRouteDialog(new AlertDialog.Builder(this).setTitle("Стратегия (до 4 дополнительных на сеанс)").setSingleChoiceItems(labels.toArray(new String[0]),keys.indexOf(item.strategy),(d,i)->{
            d.dismiss();if(!routingEditable())return;
            try{
                List<RoutingSettings.Rule> updated=new ArrayList<>();
                for(RoutingSettings.Rule rule:all)updated.add(ids.contains(RoutingPresetEditor.id(rule))?
                    new RoutingSettings.Rule(rule.action,rule.kind,rule.value,keys.get(i)):rule);
                saveRouteEdit(repo,r,updated,null);
            }catch(Exception e){routeError(e);}
        }).setNegativeButton("Отмена",null));
    }
    private void deleteRouteRules(SettingsRepository repo,RoutingSettings r,List<RoutingSettings.Rule> all,java.util.Set<String> ids){
        if(!routingEditable()||ids.isEmpty())return;
        AlertDialog confirm=showRouteDialog(new AlertDialog.Builder(this).setTitle("Удалить выбранные правила?").setMessage("Записей: "+ids.size())
            .setNegativeButton("Отмена",null).setPositiveButton("Удалить",(d,i)->{
                List<RoutingSettings.Rule> updated=new ArrayList<>(all);updated.removeIf(rule->ids.contains(RoutingPresetEditor.id(rule)));saveRouteEdit(repo,r,updated,null);
            }));
        confirm.getButton(AlertDialog.BUTTON_POSITIVE).setTextColor(routeTint(RoutingSettings.Action.BLOCK));
    }
    private void addRouteRule(SettingsRepository repo,RoutingSettings r,List<RoutingSettings.Rule> all,RoutingSettings.Action action){
        if(!routingEditable())return;
        RoutingSettings.Kind[] kinds=RoutingSettings.Kind.values();
        showRouteDialog(new AlertDialog.Builder(this).setTitle("Тип правила").setItems(routingTab==5?new String[]{"Домен / маска *.","Точный домен","IP / CIDR","Порт","GeoIP","GeoSite","Приложение","IPv4:порт"}:new String[]{"Домен / маска *.","Точный домен","IP / CIDR","Порт","GeoIP","GeoSite","Приложение"},(d,i)->{
            if(kinds[i]==RoutingSettings.Kind.APP&&(android.os.Build.VERSION.SDK_INT<29||
                    (!app.engines.available(EngineManager.SING)&&
                     !(app.engines.available(EngineManager.XRAY)&&XrayAppRouting.available())))){
                routeError(new IllegalArgumentException("Правила приложений требуют Android 10+ и совместимое ядро Xray / sing-box"));return;
            }
            if(kinds[i]==RoutingSettings.Kind.APP){
                chooseRoutingApps(Collections.emptySet(),selected->{
                    if(selected.isEmpty())return;
                    try{addRoutingValues(repo,r,all,action,kinds[i],selected);}
                    catch(Exception e){routeError(e);}
                });
                return;
            }
            EditText value=field(kinds[i]==RoutingSettings.Kind.DOMAIN?"*.yandex.ru":kinds[i]==RoutingSettings.Kind.EXACT?"example.org":"Значение");value.setSingleLine(false);value.setMinLines(2);
            LinearLayout editor=box(true);editor.setPadding(dp(16),dp(8),dp(16),dp(8));
            routeHeading(editor,"Маршрут",routeLabel(action),routeTint(action));
            editor.addView(routeNote("Один элемент на строку"));routeSpace(editor,value);
            styleForm(editor);
        AlertDialog dialog=showRouteDialog(new AlertDialog.Builder(this).setTitle("Новое правило").setView(editor).setNegativeButton("Отмена",null).setPositiveButton("Добавить",null));
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
                try{
                    addRoutingValues(repo,r,all,action,kinds[i],RoutingSettings.lines(value.getText().toString()));dialog.dismiss();
                }catch(Exception e){routeError(e);}
            });
        }).setNegativeButton("Отмена",null));
    }

    private void addRoutingValues(SettingsRepository repo,RoutingSettings r,List<RoutingSettings.Rule> all,
                                  RoutingSettings.Action action,RoutingSettings.Kind kind,java.util.Collection<String> values){
        if(values.isEmpty())throw new IllegalArgumentException("Введите значение");
        java.util.LinkedHashMap<String,RoutingSettings.Rule> map=new java.util.LinkedHashMap<>();
        for(RoutingSettings.Rule item:all)map.put(RoutingPresetEditor.id(item),item);
        for(String x:values){
            RoutingSettings.Kind actual=kind==RoutingSettings.Kind.EXACT&&x.trim().startsWith("*.")?RoutingSettings.Kind.DOMAIN:kind;
            RoutingSettings.Rule rule=new RoutingSettings.Rule(action,actual,x);String id=RoutingPresetEditor.id(rule);
            RoutingSettings.Rule previous=map.get(id);if(previous==null||previous.action!=action)map.put(id,rule);
        }
        saveRouteEdit(repo,r,new ArrayList<>(map.values()),null);
    }

    private void addCard(LinearLayout parent,View card){LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.bottomMargin=dp(10);parent.addView(card,lp);}
    private LinearLayout infoCard(String caption){
        LinearLayout card=box(true);card.setPadding(dp(14),dp(12),dp(14),dp(12));card.setBackground(shape(PANEL,18,EDGE));card.setElevation(dp(palette.light?1:0));
        card.addView(text(caption,12,MUTED,false));return card;
    }
    private TextView detailLine(LinearLayout parent,String label,int size){
        TextView t=text(label,size,INK,true);t.setSingleLine(false);t.setMaxLines(3);t.setPadding(0,dp(5),0,0);parent.addView(t,-1,-2);return t;
    }
    private void settingsEntry(LinearLayout parent,String title,String detail,Runnable action){
        LinearLayout card=infoCard(detail);TextView row=detailLine(card,title+"  ›",16);card.setContentDescription(title);card.setClickable(true);card.setFocusable(true);card.setOnClickListener(v->action.run());addCard(parent,card);
    }
    private void openBrandWebsite(){
        try{
            startActivity(new Intent(Intent.ACTION_VIEW,android.net.Uri.parse("https://igla.pro/")));
        }catch(android.content.ActivityNotFoundException | SecurityException unavailable){
            new AlertDialog.Builder(this).setMessage("Не удалось открыть сайт https://igla.pro/ в браузере.")
                .setPositiveButton("Закрыть",null).show();
        }
    }
    private void showJournal(){
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle(R.string.journal)
            .setMessage(app.journal()).setPositiveButton("Закрыть",null)
            .setNegativeButton("Скопировать",null)
            .setNeutralButton("Очистить",(d,which)->app.clearJournal()).create();
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setOnClickListener(v->{
            android.content.ClipboardManager clipboard=getSystemService(android.content.ClipboardManager.class);
            if(clipboard==null){importNotice("Буфер обмена недоступен");return;}
            android.content.ClipData clip=android.content.ClipData.newPlainText("igLA VPN · журнал ошибок",app.journal());
            android.os.PersistableBundle extras=new android.os.PersistableBundle();
            extras.putBoolean("android.content.extra.IS_SENSITIVE",true);
            clip.getDescription().setExtras(extras);
            clipboard.setPrimaryClip(clip);
            importNotice("Журнал скопирован");
        });
    }
    private ByeDpiScanner byeDpiScanner;
    private AlertDialog byeDpiDialog;
    private boolean udpVpnPermissionGranted(){try{return VpnService.prepare(this)==null;}catch(RuntimeException unavailable){return false;}}
    private void showUdpRouteDiscovery(){
        final String fingerprint=ScanNetwork.current(this);
        if(!canResetVpnSettings()||byeDpiScanner!=null||fingerprint.isEmpty()){
            importNotice("Требуется обычная сеть без VPN и других проверок");return;
        }
        final SettingsRepository repo=new SettingsRepository(this);
        final RoutingSettings snapshot;
        try{snapshot=repo.routing();if(!RoutingPresetEditor.editable(snapshot.mode))return;}catch(Exception e){routeError(e);return;}
        ScrollView scroll=new ScrollView(this);LinearLayout body=box(true);body.setPadding(dp(20),dp(8),dp(20),dp(16));scroll.addView(body);
        TextView hint=text("До 4 публичных STUN-серверов: имя или IPv4 и порт. Используйте только разрешённые серверы. Проверка напрямую раскрывает им ваш IP. Результат относится только к проверенному IPv4:порту и текущему VPN-профилю, а не ко всем UDP-приложениям.",13,MUTED,false);
        hint.setSingleLine(false);body.addView(hint);
        EditText targets=field("STUN-сервер:порт");targets.setSingleLine(false);targets.setMinLines(2);targets.setText("stun.l.google.com:19302");body.addView(targets,-1,-2);
        CheckBox vpnCheck=new CheckBox(this);vpnCheck.setText("Проверить выбранный VPN через временный TUN");
        vpnCheck.setChecked(app.selected>=0&&app.selected<app.profiles.size()&&!app.profiles.get(app.selected).isAwg());
        body.addView(vpnCheck);
        TextView report=text("",14,INK,false);report.setSingleLine(false);report.setTextIsSelectable(true);body.addView(report);
        Button apply=routingButton("Добавить подтверждённые",()->{});apply.setEnabled(false);body.addView(apply,-1,-2);
        styleForm(body);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Проверка UDP").setView(scroll).setPositiveButton("Проверить",null).setNegativeButton("Закрыть",null).create();
        final ByeDpiScanner[] owner={null};
        final List<RoutingSettings.Rule> proposed=new ArrayList<>();
        final UdpRouteEvidence.Request[] vpnOwner={null};
        final UdpRouteEvidence.Request[] vpnEvidence={null};
        final long[] measured={0};
        dialog.setOnDismissListener(d->{if(owner[0]!=null)owner[0].cancel();if(vpnOwner[0]!=null)vpnOwner[0].cancelled=true;proposed.clear();});
        apply.setOnClickListener(v->{
            if(proposed.isEmpty()||owner[0]!=null||vpnOwner[0]!=null||byeDpiScanner!=null||!canResetVpnSettings())return;
            new AlertDialog.Builder(this).setTitle("Добавить UDP-правила?")
                .setMessage("Direct и ByeDPI направляют указанные UDP-пакеты вне VPN. VPN-правила подтверждены только на выбранном профиле и требуют повторной проверки после его смены. Существующие точные правила не заменяются. Правила блокировки имеют приоритет.")
                .setNegativeButton("Отмена",null).setPositiveButton("Добавить",(d,i)->{
                    try{
                        if(!canResetVpnSettings()||byeDpiScanner!=null||!ScanNetwork.matches(fingerprint,ScanNetwork.current(this))||
                            android.os.SystemClock.elapsedRealtime()-measured[0]>600000L||
                            !repo.routing().serialize().equals(snapshot.serialize()))throw new IllegalStateException("Сеть или пресет изменились. Начните проверку заново.");
                        if(proposed.stream().anyMatch(r->r.action==RoutingSettings.Action.PROXY)){
                            UdpRouteEvidence.Request evidence=vpnEvidence[0];
                            if(evidence==null||app.selected<0||app.selected>=app.profiles.size()||
                                app.profiles.get(app.selected)!=evidence.profile||!app.engines.mode().equals(evidence.mode)||
                                !repo.connection().serialize().equals(evidence.connectionSnapshot))
                                throw new IllegalStateException("VPN-профиль или настройки изменились. Повторите проверку.");
                        }
                        List<RoutingSettings.Rule> next=new ArrayList<>(snapshot.udpRules);next.addAll(proposed);
                        repo.saveRouting(snapshot.withUdpRules(next));dialog.dismiss();routingSelection.clear();renderRoutingScreen();
                    }catch(Exception e){routeError(e);}
                }).show();
        });
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            if(owner[0]!=null){owner[0].cancel();dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(false);return;}
            if(vpnOwner[0]!=null){vpnOwner[0].cancelled=true;dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(false);return;}
            if(!canResetVpnSettings()||byeDpiScanner!=null||!ScanNetwork.matches(fingerprint,ScanNetwork.current(this)))return;
            final List<String> endpoints;
            final Profile selected=vpnCheck.isChecked()&&app.selected>=0&&app.selected<app.profiles.size()?app.profiles.get(app.selected):null;
            final String mode=app.engines.mode();
            final String connectionSnapshot;
            try{if(!repo.routing().serialize().equals(snapshot.serialize()))throw new IllegalStateException("Пресет изменился. Откройте проверку заново.");
                endpoints=UdpRouteEvidence.targets(targets.getText().toString());connectionSnapshot=repo.connection().serialize();
            }catch(Exception e){routeError(e);return;}
            proposed.clear();vpnEvidence[0]=null;apply.setEnabled(false);targets.setEnabled(false);vpnCheck.setEnabled(false);
            ByeDpiScanner runner=new ByeDpiScanner(this);owner[0]=runner;byeDpiScanner=runner;
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setText("Стоп");
            java.util.function.BiConsumer<List<UdpRouteEvidence.Row>,String> finish=(rows,extra)->{
                if(!dialog.isShowing())return;
                proposed.clear();
                String message;
                try{
                    if(!ScanNetwork.matches(fingerprint,ScanNetwork.current(this))||
                        !repo.routing().serialize().equals(snapshot.serialize()))throw new IllegalStateException("Сеть или пресет изменились");
                    proposed.addAll(UdpRouteEvidence.additions(snapshot,rows));measured[0]=android.os.SystemClock.elapsedRealtime();
                    message=UdpRouteEvidence.report(rows)+"\n"+extra+"\nНовые правила: "+proposed.size()+"\n";
                    for(RoutingSettings.Rule r:proposed)message+=r.value+" → "+routeLabel(r.action)+(r.strategy.isEmpty()?"":" · "+routeStrategyLabel(r.strategy))+"\n";
                }catch(Exception failure){proposed.clear();message="Проверка прервана: "+failure.getMessage();}
                report.setText(message);targets.setEnabled(true);vpnCheck.setEnabled(true);apply.setEnabled(!proposed.isEmpty());
                dialog.getButton(AlertDialog.BUTTON_POSITIVE).setText("Проверить");dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(true);
            };
            new Thread(()->{
                List<UdpRouteEvidence.Row> result;
                String failure;
                try{
                    result=runner.discoverUdp(endpoints,fingerprint,line->runOnUiThread(()->{if(dialog.isShowing()&&owner[0]==runner)report.setText(line);}));
                    failure="";
                }catch(Exception e){result=Collections.emptyList();failure=runner.isCancelled()?"Проверка остановлена":"Проверка прервана: "+e.getMessage();}
                final List<UdpRouteEvidence.Row> rows=result;final String error=failure;
                runOnUiThread(()->{
                    if(byeDpiScanner==runner)byeDpiScanner=null;owner[0]=null;
                    if(!dialog.isShowing())return;
                    if(runner.isCancelled()||!error.isEmpty()){finish.accept(Collections.emptyList(),error);return;}
                    if(selected==null){finish.accept(rows,"VPN/TUN не проверялся");return;}
                    if(!canResetVpnSettings()||selected.isAwg()||app.systemAlwaysOn||app.systemLockdown||
                        !udpVpnPermissionGranted()||!ScanNetwork.matches(fingerprint,ScanNetwork.current(this))){
                        finish.accept(rows,"VPN/TUN недоступен: нужен выбранный профиль и ранее выданное разрешение VPN");return;
                    }
                    if(rows.stream().noneMatch(row->!row.endpoint.isEmpty())){finish.accept(rows,"VPN/TUN: нет IPv4-адресов");return;}
                    UdpRouteEvidence.Request request=new UdpRouteEvidence.Request(selected,mode,fingerprint,connectionSnapshot,rows,(checked,note)->{
                        vpnEvidence[0]=vpnOwner[0];vpnOwner[0]=null;
                        finish.accept(checked,note);
                    });
                    vpnOwner[0]=request;app.pendingUdpRouteCheck=request;
                    report.setText("Проверка через VPN · временный TUN только для igLA");
                    app.update(State.STARTING,"Проверка UDP через VPN");
                    try{startForegroundService(new Intent(this,TunnelService.class).setAction(TunnelService.UDP_ROUTE_CHECK));}
                    catch(RuntimeException unavailable){
                        app.pendingUdpRouteCheck=null;vpnOwner[0]=null;app.fail("UDP/TUN: сервис недоступен");finish.accept(rows,"VPN/TUN не запущен");
                    }
                });
            },"igla-udp-routes").start();
        });
    }
    private void showCountryByeDpi(RoutingSettings.Mode selected){
        String code=CountryByeDpi.country(selected);
        String fingerprint=ScanNetwork.current(this);
        if(code.isEmpty()||!canResetVpnSettings()||fingerprint.isEmpty()||byeDpiScanner!=null||!ByeDpiScanner.available(this)){
            importNotice("Выберите страну маршрутизации и отключите VPN");return;
        }
        android.content.SharedPreferences prefs=ByeDpiCatalog.prefs(this);
        ScrollView scroll=new ScrollView(this);
        LinearLayout body=box(true);body.setPadding(dp(20),dp(8),dp(20),dp(16));scroll.addView(body);
        TextView hint=text("Проверка в текущей обычной сети, без VPN. Выбор страны задаёт список ресурсов, а не местоположение сети. Для VPN + ByeDPI используются подтверждённые стратегии сохранённой страны.",13,MUTED,false);
        hint.setSingleLine(false);body.addView(hint);
        CheckBox refresh=new CheckBox(this);refresh.setText("Обновить список Citizen Lab (HTTPS)");refresh.setChecked(true);body.addView(refresh);
        CheckBox vpnCheck=new CheckBox(this);vpnCheck.setText("Проверить выбранный VPN (если есть автономный HTTPS-пробник)");vpnCheck.setChecked(app.selected>=0&&app.selected<app.profiles.size());body.addView(vpnCheck);
        Button applyRoutes=routingButton("Распределить подтверждённые HTTPS",()->applyCountryRoutes(code,fingerprint));body.addView(applyRoutes,-1,-2);
        TextView report=text(CountryByeDpi.report(CountryByeDpi.read(prefs,code,fingerprint))+"\n"+CountryRouteEvidence.report(CountryRouteEvidence.read(prefs,code,fingerprint)),14,INK,false);
        report.setSingleLine(false);report.setTextIsSelectable(true);body.addView(report);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Стратегии ByeDPI · "+code)
            .setView(scroll).setPositiveButton("Проверить 59",null).setNegativeButton("Закрыть",null).create();
        final ByeDpiScanner[] owner={null};
        dialog.setOnDismissListener(d->{if(owner[0]!=null)owner[0].cancel();});
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            if(owner[0]!=null){owner[0].cancel();dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(false);return;}
            if(!canResetVpnSettings()||byeDpiScanner!=null||!ScanNetwork.matches(fingerprint,ScanNetwork.current(this))){
                report.setText("Сеть или состояние VPN изменились. Откройте проверку заново.");return;
            }
            ByeDpiScanner runner=new ByeDpiScanner(this);owner[0]=runner;byeDpiScanner=runner;
            boolean update=refresh.isChecked();refresh.setEnabled(false);vpnCheck.setEnabled(false);applyRoutes.setEnabled(false);
            final Profile testProfile=vpnCheck.isChecked()&&app.selected>=0&&app.selected<app.profiles.size()?app.profiles.get(app.selected):null;
            final String engineMode=app.engines.mode();
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setText("Стоп");
            new Thread(()->{
                String message;
                try{
                    java.util.function.ToLongFunction<String> vpnProbe=null;
                    if(testProfile!=null){
                        for(EngineManager.Candidate candidate:app.engines.candidates(testProfile,engineMode))if(candidate.engine.supportsProbe()){
                            try{
                                String config=app.engines.compileVerified(candidate.engine,testProfile,false);
                                if(!runner.isCancelled()&&ScanNetwork.matches(fingerprint,ScanNetwork.current(this))&&candidate.engine.probe(config,"https://www.google.com/generate_204")>=0){
                                    vpnProbe=host->{if(runner.isCancelled()||!ScanNetwork.matches(fingerprint,ScanNetwork.current(this)))return -1;try{return candidate.engine.probe(config,"https://"+host+"/");}catch(Exception|LinkageError unavailable){return -1;}};break;
                                }
                            }catch(Exception|LinkageError unavailable){/* no verified VPN probe */}
                        }
                    }
                    message=runner.runCountry(code,fingerprint,update,line->runOnUiThread(()->{
                    if(dialog.isShowing()&&owner[0]==runner)report.setText(line);
                }),vpnProbe);
                    if(testProfile!=null&&vpnProbe==null)message+="\nVPN: автономная проверка не подтверждена или недоступна.";
                }
                catch(Exception failure){message=(runner.isCancelled()?"Проверка остановлена":"Проверка прервана: "+failure.getMessage())
                    +"\n"+CountryByeDpi.report(CountryByeDpi.read(prefs,code,fingerprint));}
                final String result=message;
                runOnUiThread(()->{
                    if(byeDpiScanner==runner)byeDpiScanner=null;
                    owner[0]=null;
                    if(dialog.isShowing()){
                        report.setText(result);refresh.setEnabled(true);vpnCheck.setEnabled(true);applyRoutes.setEnabled(true);
                        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setText("Проверить 59");
                        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(true);
                    }
                });
            },"igla-country-byedpi").start();
        });
    }
    private void applyCountryRoutes(String country,String fingerprint){
        if(!canResetVpnSettings()||byeDpiScanner!=null||!ScanNetwork.matches(fingerprint,ScanNetwork.current(this)))return;
        try{
            SettingsRepository repo=new SettingsRepository(this);RoutingSettings old=repo.routing();
            if(!country.equals(CountryByeDpi.country(old.mode)))throw new IllegalArgumentException("Выберите проверенный страновой пресет");
            List<CountryRouteEvidence.Row> observations=CountryRouteEvidence.read(ByeDpiCatalog.prefs(this),country,fingerprint);
            List<RoutingSettings.Rule> proposed=CountryRouteEvidence.propose(old,observations);
            java.util.Set<String> existing=new java.util.HashSet<>();for(RoutingSettings.Rule r:RoutingPresetEditor.entries(old))existing.add(RoutingPresetEditor.id(r));
            StringBuilder preview=new StringBuilder();int count=0;
            for(RoutingSettings.Rule rule:proposed)if(!existing.contains(RoutingPresetEditor.id(rule))){preview.append(rule.value).append(" → ").append(routeLabel(rule.action)).append("\n");count++;}
            if(count==0){importNotice("Нет новых подтверждённых правил");return;}
            new AlertDialog.Builder(this).setTitle("Добавить "+count+" точных HTTPS-правил?")
                .setMessage(preview+"\nDirect раскрывает исходный IP. Правила UDP и существующие точные правила не меняются. Результат зависит от текущей сети.")
                .setNegativeButton("Отмена",null).setPositiveButton("Добавить",(d,i)->{
                    if(!canResetVpnSettings()||!ScanNetwork.matches(fingerprint,ScanNetwork.current(this)))return;
                    try{if(!repo.routing().serialize().equals(old.serialize()))throw new IllegalStateException("Правила изменились");
                        repo.saveRouting(RoutingPresetEditor.change(old,proposed,null));renderRoutingScreen();render();
                    }catch(Exception e){routeError(e);}
                }).show();
        }catch(Exception e){routeError(e);}
    }
    private void showByeDpiLab(){
        if(!ByeDpiScanner.available(this)){
            importNotice("ByeDPI отсутствует в этой сборке");return;
        }
        if(!canResetVpnSettings()||ScanNetwork.current(this).isEmpty()){
            importNotice("Отключите VPN и завершите проверки");return;
        }
        android.content.SharedPreferences prefs=getSharedPreferences("byedpi_lab",MODE_PRIVATE);
        ScrollView scroll=new ScrollView(this);scroll.setFillViewport(true);LinearLayout content=box(true);
        content.setPadding(dp(20),dp(8),dp(20),dp(16));scroll.addView(content);
        TextView info=text("Контроль HTTPS напрямую и через локальный SOCKS без модификации, затем подбор стратегий. Только обычная сеть без VPN; трафик приложений не перенаправляется.",14,MUTED,false);
        info.setSingleLine(false);content.addView(info);
        CheckBox autoCatalog=new CheckBox(this);autoCatalog.setText("Автообновление каталога (24 часа)");autoCatalog.setTextColor(INK);
        autoCatalog.setChecked(ByeDpiCatalog.auto(prefs));content.addView(autoCatalog);
        TextView catalogStatus=text(ByeDpiCatalog.status(prefs),12,MUTED,false);catalogStatus.setSingleLine(false);content.addView(catalogStatus);
        Button updateCatalog=button("Обновить каталог",BLUE,PANEL);content.addView(updateCatalog,-1,-2);
        Button countryStrategies=button("Рабочие стратегии страны маршрутизации",BLUE,PANEL);content.addView(countryStrategies,-1,-2);
        CheckBox autoSelect=new CheckBox(this);autoSelect.setText("Автоподбор при ошибке подключения");autoSelect.setTextColor(INK);
        autoSelect.setChecked(ByeDpiCatalog.autoSelect(prefs));content.addView(autoSelect);
        TextView labels=text("Свои стратегии · название | параметры",14,INK,true);content.addView(labels);
        EditText strategy=field("Стратегии");
        strategy.setSingleLine(false);strategy.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        strategy.setMinLines(4);strategy.setMaxLines(7);
        strategy.setText(prefs.getString("strategies",ByeDpiScanner.DEFAULT_STRATEGIES));content.addView(strategy);
        TextView help=text("Параметры TCP: --split, --disorder, --tlsrec, --oob, --disoob. UDP: --udp-fake 0–20 (отдельное число пакетов; проверка HTTPS не подтверждает UDP). Можно вставить список из буфера. Каталог дополняет список при проверке.",12,MUTED,false);
        help.setSingleLine(false);content.addView(help);
        content.addView(text("Домены для HTTPS-проверки",14,INK,true));
        EditText hosts=field("example.com");
        hosts.setSingleLine(false);hosts.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        hosts.setMinLines(2);hosts.setMaxLines(4);
        hosts.setText(prefs.getString("hosts",ByeDpiScanner.DEFAULT_HOSTS));content.addView(hosts);
        TextView result=text("Результаты — после запуска проверки",14,INK,false);
        result.setSingleLine(false);result.setTextIsSelectable(true);
        String network=ScanNetwork.current(this);
        String previous=prefs.getString("winner_"+network,"");
        if(!previous.isEmpty())result.setText("Последняя полностью успешная стратегия этой сети: "+previous);
        content.addView(result);
        styleForm(content);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("ByeDPI · подбор стратегий")
            .setView(scroll).setPositiveButton("Проверить",null).setNegativeButton("Закрыть",null)
            .create();
        byeDpiDialog=dialog;
        dialog.setOnDismissListener(d->{
            ByeDpiScanner active=byeDpiScanner;byeDpiScanner=null;
            if(active!=null)active.cancel();
            if(byeDpiDialog==dialog)byeDpiDialog=null;
        });
        dialog.show();
        countryStrategies.setOnClickListener(v->{
            if(byeDpiScanner!=null)return;
            RoutingSettings.Mode selected=new SettingsRepository(this).routing().mode;
            if(CountryByeDpi.country(selected).isEmpty()){importNotice("Сначала выберите и сохраните страну маршрутизации");return;}
            dialog.dismiss();showCountryByeDpi(selected);
        });
        if(dialog.getWindow()!=null)dialog.getWindow().setSoftInputMode(android.view.WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE|android.view.WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN);
        java.util.function.Consumer<String> catalogResult=message->{if(dialog.isShowing())catalogStatus.setText(message);};
        autoCatalog.setOnCheckedChangeListener((b,on)->{
            prefs.edit().putBoolean("catalog_auto",on).apply();
            if(on)ByeDpiCatalog.refresh(this,false,catalogResult);
        });
        autoSelect.setOnCheckedChangeListener((b,on)->{
            prefs.edit().putBoolean("auto_select",on).apply();

        });
        updateCatalog.setOnClickListener(b->{catalogStatus.setText("Обновление…");ByeDpiCatalog.refresh(this,true,catalogResult);});
        ByeDpiCatalog.refresh(this,false,catalogResult);
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            if(byeDpiScanner!=null){
                byeDpiScanner.cancel();
                dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(false);
                result.setText("Остановка проверки…");return;
            }
            if(!canResetVpnSettings()||ScanNetwork.current(this).isEmpty()){
                result.setText("Требуется обычная сеть без VPN");return;
            }
            final List<ByeDpiScanner.Strategy> strategies;final List<String> domains;
            try{strategies=ByeDpiCatalog.merged(prefs,strategy.getText().toString());domains=ByeDpiScanner.hosts(hosts.getText().toString());}
            catch(IllegalArgumentException invalid){result.setText(invalid.getMessage());return;}
            prefs.edit().putString("strategies",strategy.getText().toString()).putString("hosts",hosts.getText().toString()).apply();
            String scanNetwork=ScanNetwork.current(this);
            ByeDpiScanner runner=new ByeDpiScanner(this);byeDpiScanner=runner;
            strategy.setEnabled(false);hosts.setEnabled(false);autoSelect.setEnabled(false);autoCatalog.setEnabled(false);updateCatalog.setEnabled(false);
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setText("Стоп");
            result.setText("Запуск…");
            Thread worker=new Thread(()->{
                String finalText;
                String winner=null;boolean completed=false;
                StringBuilder details=new StringBuilder();
                try{
                    List<ByeDpiStrategySelector.Result> ranked=runner.run(strategies,domains,line->{
                        details.append(line).append('\n');
                        runOnUiThread(()->{
                            if(byeDpiScanner==runner&&dialog.isShowing())result.setText(line);
                        });
                    });
                    StringBuilder report=new StringBuilder();
                    for(ByeDpiStrategySelector.Result r:ranked){
                        report.append(r.id).append(" · ").append(r.passed).append('/').append(r.total);
                        if(r.passed>0)report.append(" · ").append(r.latencyMs).append(" мс");
                        report.append('\n');
                    }
                    ByeDpiStrategySelector.Result best=ByeDpiStrategySelector.select(ranked);
                    if(best!=null){winner=best.id;report.append("Лучшая: ").append(best.id);}
                    else report.append("Нет полностью успешной стратегии");
                    finalText=report.toString();completed=true;
                }catch(Exception failure){
                    finalText=runner.isCancelled()?"Проверка остановлена":"Проверка прервана: "+(failure.getMessage()==null?"ошибка":failure.getMessage());
                }
                final String reportText=finalText+"\n\nПодробности проверки:\n"+details,bestName=winner;final boolean scanCompleted=completed;
                runOnUiThread(()->{
                    if(byeDpiScanner!=runner||!dialog.isShowing())return;
                    byeDpiScanner=null;
                    if(scanCompleted&&!runner.isCancelled()&&ScanNetwork.matches(scanNetwork,ScanNetwork.current(this))){
                        if(bestName!=null){
                            for(ByeDpiScanner.Strategy verified:strategies)if(verified.name.equals(bestName)){
                                ByeDpiCatalog.remember(prefs,scanNetwork,verified,domains);
                                break;
                            }
                        }else prefs.edit().remove("winner_"+scanNetwork).remove("verified_"+scanNetwork).remove("verified_hosts_"+scanNetwork).apply();
                    }

                    result.setText(runner.isCancelled()?"Проверка остановлена\n\n"+details:reportText);
                    scroll.post(()->scroll.smoothScrollTo(0,Math.max(0,result.getTop()-dp(12))));
                    strategy.setEnabled(true);hosts.setEnabled(true);autoSelect.setEnabled(true);autoCatalog.setEnabled(true);updateCatalog.setEnabled(true);
                    dialog.getButton(AlertDialog.BUTTON_POSITIVE).setText("Проверить");
                    dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(true);
                });
            },"igla-byedpi-scan");worker.setDaemon(true);worker.start();
        });
    }

    private boolean canStartStandaloneByeDpi(android.content.SharedPreferences prefs){
        String network=ScanNetwork.current(this);
        return BuildConfig.SINGLE_APK_TUN&&(ConnectionMode.noVpnEnabled(this)?app.engines.noVpnAvailable(app.engines.noVpnMode())&&(ConnectionMode.read(this)==ConnectionMode.DIRECT||ByeDpiScanner.available(this)):(app.engines.available(EngineManager.SING)||app.engines.available(EngineManager.XRAY)))&&canResetVpnSettings()
            &&!app.systemAlwaysOn&&!app.systemLockdown&&byeDpiScanner==null&&!network.isEmpty()
            &&(ConnectionMode.read(this).localRouted()||!ProfileCatalog.preset(this,ProfileCatalog.Use.BYEDPI).isEmpty()||ByeDpiCatalog.autoSelect(prefs)||(!prefs.getString("verified_"+network,"").isEmpty()&&!prefs.getString("verified_hosts_"+network,"").isEmpty()));
    }
    private void startStandaloneByeDpiPermission(){
        android.content.SharedPreferences prefs=ByeDpiCatalog.prefs(this);
        if(!canStartStandaloneByeDpi(prefs)){
            importNotice("ByeDPI: проверьте стратегии, обычную сеть и отключите Always-on");return;
        }
        Profile selected=!ConnectionMode.noVpnEnabled(this)&&app.selected>=0&&app.selected<app.profiles.size()?app.profiles.get(app.selected):null;
        try{
            app.pendingByeDpi=ByeDpiStandalone.requested(this,selected,app.engines.mode());
        }catch(IllegalArgumentException invalid){
            importNotice(invalid.getMessage());
            if(ConnectionMode.read(this)==ConnectionMode.ONLY&&ByeDpiUdpPolicy.read(prefs)==ByeDpiUdpPolicy.VPN&&!ByeDpiUdpPolicy.supports(selected))showScreen(1);
            return;
        }
        app.byeDpiMode=true;app.report="";
        app.update(State.PERMISSION,ConnectionMode.read(this).label+" · разрешение VPN");
        try{
            Intent consent=VpnService.prepare(this);
            if(consent==null)startStandaloneByeDpiService();else startActivityForResult(consent,BYEDPI_VPN);
        }catch(RuntimeException failure){app.fail("ByeDPI: разрешение VPN недоступно");}
    }
    private void startStandaloneByeDpiService(){
        if(!app.byeDpiMode||app.pendingByeDpi==null||app.state!=State.PERMISSION){
            app.fail("ByeDPI: стратегия отсутствует");return;
        }
        app.update(State.STARTING,ConnectionMode.read(this).label+" · подключение");showScreen(0);
        try{startForegroundService(new Intent(this,TunnelService.class).setAction(TunnelService.BYEDPI_CONNECT));}
        catch(RuntimeException failure){app.fail("ByeDPI: не удалось запустить VPN");}
    }

    private void showAmnezia(){
        if(!AwgSession.available(this)){importNotice("AmneziaWG отсутствует в сборке");return;}
        if(!importReady())return;
        android.content.ClipboardManager clipboard=getSystemService(android.content.ClipboardManager.class);
        android.content.ClipData data=clipboard==null?null:clipboard.getPrimaryClip();
        if(data==null||data.getItemCount()==0||data.getItemAt(0).getText()==null){
            importNotice("В буфере нет текстового профиля AWG-quick");return;
        }
        String raw=data.getItemAt(0).getText().toString();
        try{Profile.fromAwgQuick(raw);}catch(IllegalArgumentException invalid){
            importNotice(invalid.getMessage());return;
        }
        importPayload(raw);
    }
    private void startAmneziaService(){
        if(!app.awgMode||app.pendingAwg==null||app.state!=State.PERMISSION){
            app.fail("AmneziaWG: профиль отсутствует");return;
        }
        app.update(State.STARTING,"AmneziaWG · подключение");
        showScreen(0);
        try{startForegroundService(new Intent(this,TunnelService.class).setAction(TunnelService.AWG_CONNECT));}
        catch(RuntimeException failure){app.fail("AmneziaWG: не удалось запустить VPN");}
    }

    private int activeModeSettings(){return SETTINGS_VPN;}
    private void openModeSettings(int tab){modeSettingsTab=SETTINGS_VPN;showScreen(2);}
    private View buildSettingsHome(){
        LinearLayout root=box(true);root.setPadding(0,dp(8),0,dp(10));renderModeSettings(root);return root;
    }
    private void renderModeSettings(LinearLayout container){
        vpnByeDpiSwitch=null;container.removeAllViews();
        container.addView(text("Настройки",26,INK,true),-1,-2);
        ScrollView sc=new ScrollView(this);LinearLayout root=box(true);sc.addView(root);
        container.addView(sc,new LinearLayout.LayoutParams(-1,0,1));
        if(BuildConfig.SINGLE_APK_TUN){
            settingsEntry(root,"Профили DNS","Источники DNS, IP-стратегия, Hosts, FakeDNS",()->showProfileCatalog(ProfileCatalog.Kind.DNS));
            settingsEntry(root,"Профили транспорта","TCP, TLS, ECH, CDN, relay, цепочки и ByeDPI",()->showProfileCatalog(ProfileCatalog.Kind.TRANSPORT));
            settingsEntry(root,"Назначение профилей","VPN · noVPN / ByeDPI · проверка",this::showProfileAssignments);
            if(ByeDpiScanner.available(this))settingsEntry(root,"Пресеты ByeDPI","Каталог стратегий и тестирование",this::showByeDpiLab);
            settingsEntry(root,"Пресеты маршрутизации","VPN · noVPN / ByeDPI · пользовательский · страны",this::chooseHomeRoutingPreset);
            settingsEntry(root,"Подписки","Подключение, транспорт, резервные серверы",this::showSubscriptionSettingsHome);
            settingsEntry(root,"Подключение","Ядро, стабильность, балансировка, системный VPN",this::showGeneralConnectionSettings);
            settingsEntry(root,"UDP / ByeDPI","Политика UDP и локальные стратегии",this::showUdpSettingsHome);
            settingsEntry(root,"Проверка серверов","Настройки новой проверки",()->showNewScan(null));
            if(!ConnectionMode.noVpnEnabled(this))settingsEntry(root,"Параметры выбранного сервера","CDN · TLS · ECH · HTTP",this::showSelectedTransport);
        }else settingsEntry(root,"Ядро VPN","Xray · sing-box",()->showSettings(0,false));
            settingsEntry(root,"Геоданные","GeoIP · GeoSite · установка и автообновление",this::showGeoDataSettings);
            settingsEntry(root,"Реестр параметров Xray","Фоновые проверки новых параметров · отдельное хранилище",()->startActivity(new Intent(this,XrayParameterRegistryActivity.class)));
            settingsEntry(root,"Проверка возможностей ядер","Локальные тесты Xray и sing-box",()->startActivity(new Intent(this,NativeCapabilityActivity.class)));
            settingsEntry(root,"UDP / звонки","STUN, новые UDP-сессии, сравнение ядер",()->startActivity(new Intent(this,UdpCallTestActivity.class)));
            settingsEntry(root,"Раздача VPN","Wi-Fi / USB · диагностика и защита",()->openGatewayOptions());
            settingsEntry(root,"Оформление",IglaUi.modeLabel(this),this::showThemeMenu);
            settingsEntry(root,"Системные настройки VPN","Always-on и системная блокировка",this::openVpnSettings);
            settingsEntry(root,"Gateway Lab / Shizuku","Расширенная диагностика",()->startActivity(new Intent(this,GatewayLabActivity.class)));
            settingsEntry(root,"Диагностика задержки","Ручная проверка активного VPN",()->{
                if(app.state!=State.ACTIVE||app.active<0){importNotice("Подключите VPN");return;}
                startService(new Intent(this,TunnelService.class).setAction(TunnelService.LATENCY_DIAGNOSTIC));
                importNotice("Результат появится в журнале");
            });
            settingsEntry(root,"TCP-пинг","Тайм-аут измерения",()->{
                int[] values={1000,2000,3000,5000};
                android.content.SharedPreferences prefs=getSharedPreferences("latency",MODE_PRIVATE);
                int current=prefs.getInt("tcp_timeout_ms",3000),selected=2;
                for(int i=0;i<values.length;i++)if(values[i]==current)selected=i;
                new AlertDialog.Builder(this).setTitle("Тайм-аут TCP").setSingleChoiceItems(new String[]{"1 с","2 с","3 с","5 с"},selected,(d,w)->{
                    prefs.edit().putInt("tcp_timeout_ms",values[w]).apply();d.dismiss();
                }).setNegativeButton("Отмена",null).show();
            });
            settingsEntry(root,"Журнал","Ошибки и диагностика",this::showJournal);
            settingsEntry(root,"Вернуть по умолчанию","Настройки всех режимов, без удаления серверов",this::confirmResetVpnSettings);
            settingsEntry(root,getString(R.string.brand_website),getString(R.string.app_name),this::openBrandWebsite);
            detailLine(root,getString(R.string.app_name)+" · "+BuildConfig.VERSION_NAME,12);

    }
    private String profilePresetKey(ProfileCatalog.Use use){
        return ProfileCatalog.presetKey(new ProfileCatalog(this).id(ProfileCatalog.Kind.TRANSPORT,use));
    }
    private boolean profileEditAllowed(){
        if(subscriptionChangeBlocked())return false;
        return dnsEditAllowed();
    }
    private boolean canEditDnsSettings(){
        return canChangeMode();
    }
    private boolean dnsEditAllowed(){
        if(canEditDnsSettings())return true;
        importNotice("Завершите текущие операции");return false;
    }
    private ProfileCatalog.Use liveTransportUse(){
        return ConnectionMode.whitelistEnabled(this)?ProfileCatalog.Use.WHITE:
            ConnectionMode.noVpnEnabled(this)?ProfileCatalog.Use.DIRECT:ProfileCatalog.Use.VPN;
    }
    private boolean activeTransportProfile(String id){
        ProfileCatalog catalog=new ProfileCatalog(this);
        return id.equals(liveTransportUse()==ProfileCatalog.Use.VPN?catalog.serverTransport(selectedTransportServer()):catalog.id(ProfileCatalog.Kind.TRANSPORT,liveTransportUse()));
    }
    private boolean activeByeDpiPreset(String id){
        return activeTransportProfile(id)||ConnectionMode.read(this).byeDpiEnabled()&&
            id.equals(new ProfileCatalog(this).id(ProfileCatalog.Kind.TRANSPORT,ProfileCatalog.Use.DIRECT));
    }
    private boolean activeDnsTransport(String id){
        ProfileCatalog catalog=new ProfileCatalog(this);
        return activeTransportProfile(id)||id.equals(catalog.id(ProfileCatalog.Kind.TRANSPORT,ProfileCatalog.Use.DIRECT));
    }
    private boolean activeDnsProfile(String id){
        ProfileCatalog catalog=new ProfileCatalog(this);
        return id.equals(catalog.dnsId(liveTransportUse()==ProfileCatalog.Use.VPN?catalog.serverTransport(selectedTransportServer()):catalog.id(ProfileCatalog.Kind.TRANSPORT,liveTransportUse())))
            ||id.equals(catalog.dnsId(catalog.id(ProfileCatalog.Kind.TRANSPORT,ProfileCatalog.Use.DIRECT)));
    }
    private void reconnectPreset(){
        // A preset edit restarts the running server, not a different highlighted row.
        if(app.state==State.ACTIVE&&app.active>=0&&app.active<app.profiles.size()&&!ConnectionMode.noVpnEnabled(this))
            app.select(app.active);
        reconnectMode();
    }
    private void presetSaved(boolean reconnect){
        refreshModeSettings();
        if(reconnect&&modeReconnectPending())reconnectPreset();else app.refresh();
    }
    private void namedPresetDialog(SettingsPage<?> page,Runnable save,String title,java.util.function.BooleanSupplier active,ProfileCatalog.Kind kind,String id,String key){
        android.content.SharedPreferences prefs=getSharedPreferences("igla_settings",MODE_PRIVATE);
        String storageKey=ProfileCatalog.key(kind,id,key);
        boolean[] changed={false};
        settingsDialog(Collections.singletonList(page),0,()->{
            if(!canEditDnsSettings())throw new IllegalStateException("Завершите текущие операции");
            String before=prefs.getString(storageKey,null);
            save.run();
            changed[0]=!java.util.Objects.equals(before,prefs.getString(storageKey,null));
        },title,()->changed[0]&&active.getAsBoolean(),this::reconnectPreset);
    }
    private void showProfileCatalog(ProfileCatalog.Kind kind){
        try{
            ProfileCatalog catalog=new ProfileCatalog(this);List<String> ids=catalog.ids(kind);
            String[] labels=ids.stream().map(id->catalog.label(kind,id)).toArray(String[]::new);
            new AlertDialog.Builder(this).setTitle(kind==ProfileCatalog.Kind.DNS?"Профили DNS":"Профили транспорта")
                .setItems(labels,(d,i)->showProfileActions(kind,ids.get(i)))
                .setNeutralButton("+ Создать",(d,w)->showProfileName(kind,null,false))
                .setNegativeButton("Закрыть",null).show();
        }catch(RuntimeException e){importNotice(e.getMessage());}
    }
    private void showProfileActions(ProfileCatalog.Kind kind,String id){
        ProfileCatalog catalog=new ProfileCatalog(this);
        new AlertDialog.Builder(this).setTitle(catalog.label(kind,id))
            .setItems(new String[]{"Редактировать","Дублировать","Переименовать","Удалить"},(d,i)->{
                if(i!=0&&!dnsEditAllowed())return;
                if(i==0){if(kind==ProfileCatalog.Kind.DNS)showNamedDnsProfile(id);else showNamedTransportProfile(id);}
                else if(i==1||i==2)showProfileName(kind,id,i==2);
                else new AlertDialog.Builder(this).setTitle("Удалить профиль?").setMessage(catalog.label(kind,id))
                    .setNegativeButton("Отмена",null).setPositiveButton("Удалить",(x,y)->{
                        try{if(!dnsEditAllowed())return;catalog.delete(kind,id);showProfileCatalog(kind);refreshModeSettings();}
                        catch(RuntimeException invalid){importNotice(invalid.getMessage());}
                    }).show();
            }).setNegativeButton("Назад",(d,w)->showProfileCatalog(kind)).show();
    }
    private void showProfileName(ProfileCatalog.Kind kind,String id,boolean rename){
        if(!dnsEditAllowed())return;
        ProfileCatalog catalog=new ProfileCatalog(this);EditText name=field("Название");
        if(id!=null)name.setText(catalog.label(kind,id)+(rename?"":" (копия)"));
        AlertDialog d=new AlertDialog.Builder(this).setTitle(rename?"Переименовать":"Новый профиль")
            .setView(name).setNegativeButton("Отмена",null).setPositiveButton("Сохранить",null).create();
        d.show();d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            try{if(!dnsEditAllowed())return;
                if(rename)catalog.rename(kind,id,name.getText().toString());else catalog.create(kind,name.getText().toString(),id);
                d.dismiss();refreshModeSettings();showProfileCatalog(kind);
            }catch(RuntimeException invalid){name.setError(invalid.getMessage());}
        });
    }
    private void showNamedDnsProfile(String id){
        if(!dnsEditAllowed())return;
        ProfileCatalog catalog=new ProfileCatalog(this);DnsSettings initial=catalog.dns(id);
        LinearLayout wrap=box(true);wrap.setPadding(dp(16),dp(8),dp(16),dp(12));
        if(ConnectionMode.noVpnEnabled(this)&&activeDnsProfile(id))wrap.addView(routeNote("noVPN / HEV: источник DNS применяется. IP-стратегия ограничивает A/AAAA; IP-режим транспорта имеет приоритет. FakeDNS и Hosts не поддерживаются; заполненные Hosts препятствуют подключению."));
        Spinner source=dnsSourcePicker(wrap,"Источник DNS",initial.vpnSource);
        EditText address=field("Адрес DNS (udp://IP, tcp://IP, https://IP/dns-query, tls://IP)");
        address.setText(initial.remote.address());routeSpace(wrap,address);bindCustomDnsField(source,address);
        CheckBox distinctDirect=new CheckBox(this);distinctDirect.setText("Отдельный DNS Direct");distinctDirect.setChecked(initial.split);wrap.addView(distinctDirect);
        LinearLayout directForm=box(true);wrap.addView(directForm);
        Spinner directSource=dnsSourcePicker(directForm,"DNS Direct",initial.directSource);
        EditText directAddress=field("Адрес DNS Direct");directAddress.setText(initial.domestic.address());routeSpace(directForm,directAddress);bindCustomDnsField(directSource,directAddress);
        directForm.setVisibility(distinctDirect.isChecked()?View.VISIBLE:View.GONE);
        distinctDirect.setOnCheckedChangeListener((b,checked)->directForm.setVisibility(checked?View.VISIBLE:View.GONE));
        Spinner strategy=new Spinner(this);strategy.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,
            new String[]{"IPv4 + IPv6","Только IPv4","Только IPv6"}));strategy.setSelection(initial.strategy.ordinal());
        wrap.addView(routeNote("IP-стратегия"));wrap.addView(strategy);
        CheckBox fake=new CheckBox(this);fake.setText("FakeDNS (sing-box / TUN)");fake.setChecked(initial.fake);wrap.addView(fake);
        CheckBox scanDns=new CheckBox(this);scanDns.setText("Применять DNS при проверке серверов");scanDns.setChecked(initial.enabled);wrap.addView(scanDns);
        wrap.addView(routeNote("Hosts · домен и IP, по одному на строку"));
        EditText hosts=field("example.org 192.0.2.1");hosts.setSingleLine(false);hosts.setMinLines(3);hosts.setText(initial.hostText());wrap.addView(hosts);
        SettingsPage<DnsSettings> page=new SettingsPage<>("DNS","Авто: защищённый DNS для VPN, DNS сети для Direct и ByeDPI. DNS сети всегда обращается к DNS Wi-Fi или оператора напрямую, мимо VPN. В Lockdown недоступен. В смешанной маршрутизации IP-стратегия и Hosts основного профиля общие. ECH требует DoH.",
            wrap,()->{
                DnsSettings chosen=ProfileCatalog.single(selectedDnsSource(source),address.getText().toString(),DnsSettings.Strategy.values()[strategy.getSelectedItemPosition()],fake.isChecked(),hosts.getText().toString());
                String direct=directAddress.getText().toString();
                return new DnsSettings(scanDns.isChecked(),distinctDirect.isChecked(),chosen.fake,chosen.remote.address(),direct,
                    chosen.strategy,chosen.hostText(),selectedDnsSource(directSource),chosen.byeDpiSource,chosen.byeDpi.address(),chosen.vpnCustom,chosen.vpnSource);
            });
        styleSettingsForm(page.form);
        final android.app.Dialog[] editor={null};
        editor[0]=transportForm(catalog.label(ProfileCatalog.Kind.DNS,id),page.form,null,()->{
            try{if(!dnsEditAllowed())return;
                DnsSettings before=catalog.dns(id),next=ProfileCatalog.single(DnsSettings.Source.AUTO,DnsSettings.DEFAULT_VPN_DNS,DnsSettings.Strategy.AUTO,false,"");
                catalog.saveDns(id,next);editor[0].dismiss();
                presetSaved(!before.serialize().equals(catalog.dns(id).serialize())&&activeDnsProfile(id));showNamedDnsProfile(id);
            }catch(Exception invalid){importNotice(invalid.getMessage());}
        },()->{
            try{if(!dnsEditAllowed())return;
                DnsSettings before=catalog.dns(id),next=page.read.get();
                saveManualDns(source,address,before.remote.address());saveManualDns(directSource,directAddress,before.domestic.address());
                catalog.saveDns(id,next);editor[0].dismiss();
                presetSaved(!before.serialize().equals(catalog.dns(id).serialize())&&activeDnsProfile(id));
            }catch(Exception invalid){importNotice(invalid.getMessage());}
        },true);
    }
    private android.app.Dialog transportForm(String title,LinearLayout content,CheckBox all,
            Runnable reset,Runnable close,boolean saveOnBack){
        styleForm(content);
        ScrollView scroll=new ScrollView(this);scroll.addView(content);
        LinearLayout panel=box(true);
        panel.addView(scroll,new LinearLayout.LayoutParams(-1,-2));
        if(all!=null)formAdd(panel,all,0,4);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle(title).setView(panel)
            .setNeutralButton("По умолчанию",null).setPositiveButton("Закрыть",null).create();
        dialog.setOwnerActivity(this);
        if(saveOnBack){dialog.setCancelable(false);dialog.setOnKeyListener((d,k,e)->{
            if(k==android.view.KeyEvent.KEYCODE_BACK){if(e.getAction()==android.view.KeyEvent.ACTION_UP)close.run();return true;}return false;
        });}
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v->reset.run());
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->close.run());
        Window window=dialog.getWindow();
        if(window!=null)window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE|WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN);
        return dialog;
    }
    private void showNamedTransportProfile(String id){
        if(!dnsEditAllowed())return;
        ProfileCatalog catalog=new ProfileCatalog(this);
        SettingsRepository repo=new SettingsRepository(this,SettingsRepository.Scope.VPN,null,id);
        LinearLayout root=box(true);root.setPadding(dp(16),dp(8),dp(16),dp(8));
        CheckBox overrideAll=new CheckBox(this);overrideAll.setText("Переопределить все");overrideAll.setChecked(catalog.transportFields(id).override.containsAll(TransportFields.KEYS));
        overrideAll.setOnClickListener(v->{
            try{TransportFields fields=catalog.transportFields(id);fields.override.clear();if(overrideAll.isChecked())fields.override.addAll(TransportFields.KEYS);
                catalog.saveTransportFields(id,fields);presetSaved(activeTransportProfile(id));}
            catch(RuntimeException invalid){importNotice(invalid.getMessage());}
        });
        formAdd(root,text("Сеть и соединение",16,INK,true),0,8);
        LinearLayout dnsRow=box(false);
        Button dnsChoice=routingButton("DNS: "+catalog.label(ProfileCatalog.Kind.DNS,catalog.dnsId(id))+"  ▾",()->{});
        flex(dnsRow,dnsChoice);
        Button dnsGear=button("⚙",MINT,PANEL);dnsGear.setContentDescription("Редактировать DNS-пресет");
        dnsGear.setPadding(0,0,0,0);
        LinearLayout.LayoutParams dnsGearParams=new LinearLayout.LayoutParams(dp(48),dp(48));dnsGearParams.setMarginStart(dp(6));
        dnsRow.addView(dnsGear,dnsGearParams);root.addView(dnsRow,-1,-2);
        dnsChoice.setOnClickListener(v->{
            if(!dnsEditAllowed())return;
            List<String> ids=catalog.ids(ProfileCatalog.Kind.DNS);
            String[] labels=ids.stream().map(dns->catalog.label(ProfileCatalog.Kind.DNS,dns)).toArray(String[]::new);
            new AlertDialog.Builder(this).setTitle("Пресет DNS").setSingleChoiceItems(labels,ids.indexOf(catalog.dnsId(id)),(d,i)->{
                try{if(!dnsEditAllowed())return;
                    boolean changed=!catalog.dnsId(id).equals(ids.get(i));
                    catalog.setDnsId(id,ids.get(i));
                    dnsChoice.setText("DNS: "+labels[i]+"  ▾");d.dismiss();
                    presetSaved(changed&&activeDnsTransport(id));}
                catch(RuntimeException invalid){importNotice(invalid.getMessage());}
            }).setNegativeButton("Отмена",null).show();
        });
        dnsGear.setOnClickListener(v->{if(dnsEditAllowed())showNamedDnsProfile(catalog.dnsId(id));});
        settingsEntry(root,"Сеть и Mux","MTU, IP, UDP, Vision, Sniffing, Mux",()->showNamedConnectionSection(repo,id,"network"));
        settingsEntry(root,"TCP","Keep Alive, Fast Open, Multipath",()->showNamedConnectionSection(repo,id,"tcp"));
        formAdd(root,text("Маскировка и обход",16,INK,true),16,8);
        settingsEntry(root,"ByeDPI","Включение, выбор и загрузка пресетов",()->showNamedByeDpi(id));
        settingsEntry(root,"TLS и ECH","ECH, sing-box TLS fragment",()->showNamedConnectionSection(repo,id,"tls"));
        settingsEntry(root,"Fragmentation","Xray и sing-box",()->showNamedConnectionSection(repo,id,"fragment"));
        settingsEntry(root,"Noise","UDP Noise · Xray",()->showNamedConnectionSection(repo,id,"noise"));
        settingsEntry(root,"CDN / Domain Fronting","HTTP, Host и SNI",()->showTransportFields(id,TransportFields.CDN,"CDN / Domain Fronting"));
        formAdd(root,text("Промежуточные соединения",16,INK,true),16,8);
        settingsEntry(root,"Релеи и HTTPS","Порядок и параметры промежуточных соединений",()->chooseUnifiedTransport(repo,id));
        settingsEntry(root,"Цепочки прокси","Порядок серверов из общего пула",()->{
            showPresetChain(repo,id);
        });
        styleForm(root);
        final android.app.Dialog[] editor={null};
        editor[0]=transportForm(catalog.label(ProfileCatalog.Kind.TRANSPORT,id),root,overrideAll,()->{
            try{if(!dnsEditAllowed())return;catalog.resetTransport(id);editor[0].dismiss();presetSaved(activeTransportProfile(id));showNamedTransportProfile(id);}
            catch(RuntimeException invalid){importNotice(invalid.getMessage());}
        },()->editor[0].dismiss(),false);
        editor[0].getWindow().getDecorView().getViewTreeObserver().addOnWindowFocusChangeListener(focused->{
            if(focused)overrideAll.setChecked(catalog.transportFields(id).override.containsAll(TransportFields.KEYS));
        });
    }

    private void chooseNamedRouting(boolean manage){
        if(!routingEditable())return;
        ProfileCatalog catalog=new ProfileCatalog(this);
        List<String> ids=catalog.routingIds();
        List<String> labels=new ArrayList<>();
        for(String id:ids)labels.add(catalog.routingLabel(id)+(catalog.routingIssues(id).isEmpty()?"":" ⚠"));
        labels.add(manage?"Создать пресет…":"Управление пресетами…");
        new AlertDialog.Builder(this).setTitle("Пресеты маршрутизации")
            .setItems(labels.toArray(new String[0]),(dialog,index)->{
                if(index==ids.size()){if(manage)showNamedRoutingProfile(null);else chooseNamedRouting(true);return;}
                String id=ids.get(index);
                if(manage){showNamedRoutingProfile(id);return;}
                Runnable select=()->{
                    try{if(!routingEditable())return;new SettingsRepository(this).selectNamedRouting(id);routingQuery="";routingChanged();}
                    catch(RuntimeException invalid){routeError(invalid);}
                };
                String issue=catalog.routingIssues(id);
                if(issue.isEmpty())select.run();
                else new AlertDialog.Builder(this).setTitle("Неполная маршрутизация").setMessage(issue+"\n\nПрименить только поддерживаемые правила?")
                    .setNegativeButton("Отмена",null).setPositiveButton("Применить",(d,i)->select.run()).show();
            }).setNegativeButton("Закрыть",null).show();
    }
    private void showNamedRoutingProfile(String id){
        ProfileCatalog catalog=new ProfileCatalog(this);boolean create=id==null;
        RoutingSettings initial=create?RoutingSettings.defaults():catalog.routingProfile(id);
        LinearLayout form=box(true);form.setPadding(dp(16),dp(8),dp(16),dp(12));
        EditText name=field("Название");name.setText(create?"":catalog.routingLabel(id));formAdd(form,name,0,8);
        if(!create&&!catalog.routingIssues(id).isEmpty())form.addView(routeNote(catalog.routingIssues(id)));
        Spinner fallback=new Spinner(this);fallback.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,new String[]{"VPN","Direct"}));
        fallback.setSelection(initial.fallback()==RoutingSettings.Action.DIRECT?1:0);
        form.addView(routeNote("Остальной трафик"));form.addView(fallback);
        Spinner strategy=new Spinner(this);strategy.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,new String[]{"AsIs","IPIfNonMatch (Xray)","IPOnDemand (Xray)","Resolve (sing-box)"}));
        strategy.setSelection(initial.domainStrategy.ordinal());form.addView(routeNote("DomainStrategy"));form.addView(strategy);
        EditText rules=field("proxy domain example.org");rules.setSingleLine(false);rules.setMinLines(6);
        rules.setText(initial.ruleText());form.addView(routeNote("Правила · действие, тип, значение"));form.addView(rules);
        final android.app.Dialog[] editor={null};
        if(!create){
            Button remove=button("Удалить",PEACH,PANEL);formAdd(form,remove,8,8);
            remove.setOnClickListener(v->new AlertDialog.Builder(this).setTitle("Удалить пресет?").setNegativeButton("Отмена",null).setPositiveButton("Удалить",(d,i)->{
                try{catalog.deleteRouting(id);editor[0].dismiss();chooseNamedRouting(true);}catch(RuntimeException invalid){importNotice(invalid.getMessage());}
            }).show());
        }
        styleForm(form);
        editor[0]=transportForm(create?"Новый пресет маршрутизации":catalog.routingLabel(id),form,null,()->{
            fallback.setSelection(0);strategy.setSelection(0);rules.setText("");
        },()->{
            try{
                List<RoutingSettings.Rule> list=RoutingSettings.parseRules(rules.getText().toString());
                RoutingSettings.DomainStrategy ds=RoutingSettings.DomainStrategy.values()[strategy.getSelectedItemPosition()];
                RoutingSettings.Action route=fallback.getSelectedItemPosition()==0?RoutingSettings.Action.PROXY:RoutingSettings.Action.DIRECT;
                RoutingSettings next=list.isEmpty()&&route==RoutingSettings.Action.PROXY&&ds==RoutingSettings.DomainStrategy.AS_IS&&initial.udpRules.isEmpty()?RoutingSettings.defaults():
                    new RoutingSettings(RoutingSettings.Mode.CUSTOM,RoutingSettings.Apps.ALL,Collections.emptyList(),Collections.emptyList(),list,false,Collections.emptyList(),ds,false,route,initial.udpRules);
                if(create)catalog.createRouting(name.getText().toString(),next);
                else catalog.saveRoutingProfile(id,name.getText().toString(),next);
                if(!create&&id.equals(catalog.activeRoutingId())){
                    new SettingsRepository(this).selectNamedRouting(id);routingChanged();
                }
                editor[0].dismiss();chooseNamedRouting(true);
            }catch(RuntimeException invalid){importNotice(invalid.getMessage());}
        },true);
    }

    private void showNamedByeDpi(String id){
        if(!dnsEditAllowed())return;
        ProfileCatalog catalog=new ProfileCatalog(this);
        LinearLayout root=box(true);root.setPadding(dp(16),dp(8),dp(16),dp(8));
        CheckBox bye=new CheckBox(this);bye.setText("Использовать ByeDPI");bye.setChecked(catalog.byeDpi(id));root.addView(bye,-1,-2);
        String presetKey=ProfileCatalog.presetKey(id);
        android.content.SharedPreferences byePrefs=ByeDpiCatalog.prefs(this);
        LinearLayout byeFields=box(true);
        Button preset=routingButton("Пресет: "+ByeDpiPresets.title(byePrefs.getString(presetKey,""))+"  ▾",()->{});
        preset.setEnabled(ByeDpiScanner.available(this));formAdd(byeFields,preset,0,8);
        Button downloadBye=routingButton("Загрузка пресетов ByeDPI",this::showByeDpiLab);formAdd(byeFields,downloadBye,0,8);
        byeFields.setVisibility(bye.isChecked()?View.VISIBLE:View.GONE);
        formAdd(root,byeFields,8,16);
        preset.setOnClickListener(v->{
            if(!dnsEditAllowed())return;
            String before=byePrefs.getString(presetKey,"");
            chooseByeDpiPreset(presetKey,()->{
                String selected=byePrefs.getString(presetKey,"");
                preset.setText("Пресет: "+ByeDpiPresets.title(selected)+"  ▾");
                presetSaved(!before.equals(selected)&&activeByeDpiPreset(id));
            });
        });
        bye.setOnClickListener(v->{
            boolean requested=bye.isChecked(),previous=catalog.byeDpi(id);
            if(!dnsEditAllowed()||requested==previous){
                bye.setChecked(previous);byeFields.setVisibility(previous?View.VISIBLE:View.GONE);return;
            }
            try{
                catalog.saveByeDpi(id,requested);
            }catch(RuntimeException invalid){
                bye.setChecked(previous);byeFields.setVisibility(previous?View.VISIBLE:View.GONE);
                importNotice(invalid.getMessage());return;
            }
            byeFields.setVisibility(requested?View.VISIBLE:View.GONE);
            presetSaved(activeTransportProfile(id));
        });
        styleForm(root);
        final android.app.Dialog[] editor={null};
        editor[0]=transportForm("ByeDPI",root,null,()->{
            try{if(!dnsEditAllowed())return;catalog.saveByeDpi(id,false);byePrefs.edit().remove(presetKey).apply();editor[0].dismiss();presetSaved(activeTransportProfile(id));showNamedByeDpi(id);}
            catch(RuntimeException invalid){importNotice(invalid.getMessage());}
        },()->editor[0].dismiss(),false);
    }
    private void showPresetChain(SettingsRepository repo,String id){
        SettingsPage<ChainSettings> page=chainPage(repo);styleSettingsForm(page.form);
        final android.app.Dialog[] editor={null};
        editor[0]=transportForm("Цепочки прокси",page.form,null,()->{
            try{if(!dnsEditAllowed())return;repo.saveChain(ChainSettings.defaults());editor[0].dismiss();presetSaved(activeTransportProfile(id));showPresetChain(repo,id);}
            catch(RuntimeException invalid){importNotice(invalid.getMessage());}
        },()->{
            try{if(!dnsEditAllowed())return;ChainSettings next=page.read.get(),before=repo.chain();repo.saveChain(next);editor[0].dismiss();presetSaved((before.enabled!=next.enabled||!before.entryIds.equals(next.entryIds))&&activeTransportProfile(id));}
            catch(RuntimeException invalid){importNotice(invalid.getMessage());}
        },true);
    }
    private void showNamedConnectionSection(SettingsRepository repo,String id,String section){
        if("network".equals(section)){
            SettingsPage<ConnectionSettings> page=connectionPage(repo,section);styleSettingsForm(page.form);
            final android.app.Dialog[] editor={null};
            editor[0]=transportForm("Сеть и Mux",page.form,null,()->{
                try{if(!dnsEditAllowed())return;repo.saveConnection(repo.connection().networkDefaults());editor[0].dismiss();presetSaved(activeTransportProfile(id));showNamedConnectionSection(repo,id,section);}
                catch(RuntimeException invalid){importNotice(invalid.getMessage());}
            },()->{
                try{if(!dnsEditAllowed())return;ConnectionSettings next=page.read.get(),before=repo.connection();boolean changed=!before.serialize().equals(next.serialize());repo.saveConnection(next);editor[0].dismiss();presetSaved(changed&&activeTransportProfile(id));}
                catch(Exception invalid){importNotice(invalid.getMessage());}
            },true);
        }else{
            String[] keys="tcp".equals(section)?TransportFields.TCP:"tls".equals(section)?TransportFields.TLS:"fragment".equals(section)?TransportFields.FRAGMENT:TransportFields.NOISE;
            showTransportFields(id,keys,"tcp".equals(section)?"TCP":"tls".equals(section)?"TLS и ECH":"fragment".equals(section)?"Fragmentation":"Noise");
        }
    }
    private void showTransportFields(String id,String[] keys,String title){
        if(!dnsEditAllowed())return;
        ProfileCatalog catalog=new ProfileCatalog(this);TransportFields fields=catalog.transportFields(id);
        ConnectionSettings legacy=catalog.transport(id);
        final String originalFields=fields.serialize();
        fields.seedLegacy(legacy,keys);
        SubscriptionFronting previousFronting=null;
        if(keys==TransportFields.CDN&&fields.cdnEndpoint==null){
            previousFronting=new SettingsRepository(this,SettingsRepository.Scope.VPN,null,id).legacySubscriptionFronting();
            if(previousFronting!=null){
                fields.values.putIfAbsent("host",previousFronting.host);
                fields.values.putIfAbsent("sni",previousFronting.sni);
                if(new SettingsRepository(this,SettingsRepository.Scope.VPN,null,id).subscriptionPlan().stream().anyMatch(mode->mode.startsWith("fronting")))
                    fields.values.putIfAbsent("cdnMode","fronting");
                fields.cdnEndpoint=previousFronting.cdn;fields.cdnTimeout=previousFronting.timeoutSeconds;
            }
        }
        LinearLayout panel=box(true);panel.setPadding(dp(16),dp(8),dp(16),dp(8));
        CheckBox genericFragment=new CheckBox(this);genericFragment.setText("Совместимая фрагментация (TLS ClientHello)");genericFragment.setChecked(legacy.fragment);
        if(keys==TransportFields.FRAGMENT)formAdd(panel,genericFragment,0,8);
        final EditText[] echResolver={null},echStatic={null},fragmentDraft={null};
        final Spinner[] echMode={null},cdnMode={null};
        formAdd(panel,routeNote("Пустое поле — не задано. Без галочки справа значение используется только при отсутствии в ссылке сервера."),0,8);
        LinearLayout header=box(false);flex(header,text("Параметр",14,MUTED,false));header.addView(text("Переопр.",12,MUTED,false));formAdd(panel,header,0,4);
        java.util.Map<String,java.util.function.Supplier<String>> reads=new java.util.LinkedHashMap<>();
        java.util.Map<String,CheckBox> overrides=new java.util.LinkedHashMap<>();
        for(String key:keys){
            String label=transportFieldLabel(key),old=fields.values.getOrDefault(key,"");
            formAdd(panel,text(label,14,INK,false),4,4);
            LinearLayout row=box(false);row.setGravity(Gravity.CENTER_VERTICAL);
            if(TransportFields.bool(key)){
                String[] values={"","true","false"};
                Spinner value=new Spinner(this);value.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,new String[]{"Не задано","Включено","Выключено"}));
                value.setSelection(old.isEmpty()?0:("true".equalsIgnoreCase(old)||"1".equals(old))?1:2);flex(row,value);
                reads.put(key,()->values[value.getSelectedItemPosition()]);
            }else if("cdnHttp".equals(key)||"cdnMode".equals(key)||"fragmentPackets".equals(key)||"ech".equals(key)){
                String[] values="cdnHttp".equals(key)?new String[]{"","h2","h3"}:"cdnMode".equals(key)?new String[]{"","fronting"}:"fragmentPackets".equals(key)?new String[]{"","tlshello","all","custom"}:new String[]{"","off","auto","custom"};
                String[] labels="cdnHttp".equals(key)?new String[]{"Не задано","HTTP/2","HTTP/3"}:"cdnMode".equals(key)?new String[]{"Не задано","Domain Fronting"}:"fragmentPackets".equals(key)?new String[]{"Не задано","TLS ClientHello","Все","Диапазон"}:new String[]{"Из конфигурации","Выключено","Авто","Статический"};
                Spinner value=new Spinner(this);value.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,labels));
                int found=Arrays.asList(values).indexOf(old);value.setSelection(found<0?values.length-1:found);flex(row,value);
                if("cdnMode".equals(key))cdnMode[0]=value;
                if(values.length==4){
                    EditText custom=field("ech".equals(key)?"ECHConfigList (Base64)":"1-3");custom.setText(found<0?old:"ech".equals(key)?fields.echStaticDraft:fields.fragmentPacketsDraft);
                    LinearLayout extra=box(true);extra.addView(row);
                    LinearLayout customRow=box(false);custom.setCompoundDrawablesRelative(null,null,null,null);flex(customRow,custom);
                    Button paste=button("📋",BLUE,PANEL);paste.setContentDescription("Вставить из буфера: "+label);customRow.addView(paste,dp(44),dp(44));paste.setOnClickListener(v->pasteClipboard(custom));
                    LinearLayout dohRow=box(true);
                    if("ech".equals(key)){
                        echMode[0]=value;echStatic[0]=custom;
                        echResolver[0]=relayPasteField(dohRow,"DoH для ECH","https://1.1.1.1/dns-query",legacy.echDoh);
                        extra.addView(dohRow);
                    }else fragmentDraft[0]=custom;
                    extra.addView(customRow);formAdd(panel,extra,0,8);
                    customRow.setVisibility(value.getSelectedItemPosition()==3?View.VISIBLE:View.GONE);
                    dohRow.setVisibility(value.getSelectedItemPosition()==2?View.VISIBLE:View.GONE);
                    value.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener(){public void onItemSelected(AdapterView<?> p,View v,int n,long l){
                        customRow.setVisibility(n==3?View.VISIBLE:View.GONE);dohRow.setVisibility(n==2?View.VISIBLE:View.GONE);
                    }public void onNothingSelected(AdapterView<?> p){}});
                    reads.put(key,()->{if(value.getSelectedItemPosition()!=3)return values[value.getSelectedItemPosition()];String entered=custom.getText().toString().trim();if(entered.isEmpty())throw new IllegalArgumentException("Заполните "+label);return entered;});
                }else reads.put(key,()->values[value.getSelectedItemPosition()]);
            }else{
                EditText value=field("");value.setText(old);value.setCompoundDrawablesRelative(null,null,null,null);flex(row,value);
                Button paste=button("📋",BLUE,PANEL);paste.setPadding(0,0,0,0);paste.setContentDescription("Вставить из буфера: "+label);row.addView(paste,dp(44),dp(44));paste.setOnClickListener(v->pasteClipboard(value));
                reads.put(key,()->value.getText().toString().trim());
            }
            CheckBox force=new CheckBox(this);force.setContentDescription("Переопределить: "+label);force.setChecked(fields.override.contains(key));row.addView(force);overrides.put(key,force);
            if(row.getParent()==null)formAdd(panel,row,0,8);
        }
        final EditText[] cdnEndpoint={null},cdnTimeout={null};
        if(keys==TransportFields.CDN){
            LinearLayout extra=box(true);
            cdnEndpoint[0]=relayPasteField(extra,"Адрес CDN (для загрузки подписок)","Домен или публичный IP",fields.cdnEndpoint==null?"":fields.cdnEndpoint);
            cdnTimeout[0]=dpiField(extra,"Таймаут загрузки, с","15–90",String.valueOf(fields.cdnTimeout));
            cdnTimeout[0].setInputType(InputType.TYPE_CLASS_NUMBER);
            Runnable timeoutVisibility=()->fieldVisible(cdnTimeout[0],!cdnEndpoint[0].getText().toString().trim().isEmpty());
            timeoutVisibility.run();
            cdnEndpoint[0].addTextChangedListener(new TextWatcher(){public void beforeTextChanged(CharSequence v,int start,int count,int after){}public void onTextChanged(CharSequence v,int start,int before,int count){timeoutVisibility.run();}public void afterTextChanged(Editable v){}});
            formAdd(extra,routeNote("Host и SNI общие. Адрес CDN необязателен для VPN; для подписок требуется совместимый CDN."),0,8);
            if(previousFronting!=null&&(!previousFronting.host.equals(fields.values.get("host"))||!previousFronting.sni.equals(fields.values.get("sni"))))
                formAdd(extra,routeNote("В старых настройках подписок были другие Host/SNI. Проверьте общие значения перед сохранением."),0,8);
            formAdd(panel,extra,0,8);
            extra.setVisibility(cdnMode[0].getSelectedItemPosition()==1?View.VISIBLE:View.GONE);
            cdnMode[0].setOnItemSelectedListener(new AdapterView.OnItemSelectedListener(){
                public void onItemSelected(AdapterView<?> p,View v,int i,long l){extra.setVisibility(i==1?View.VISIBLE:View.GONE);}
                public void onNothingSelected(AdapterView<?> p){}
            });
        }
        CheckBox all=new CheckBox(this);all.setText("Переопределить все");all.setChecked(fields.override.containsAll(Arrays.asList(keys)));
        all.setOnClickListener(v->{boolean enabled=all.isChecked();for(CheckBox cb:overrides.values())cb.setChecked(enabled);});
        for(CheckBox cb:overrides.values())cb.setOnCheckedChangeListener((v,on)->all.setChecked(overrides.values().stream().allMatch(CheckBox::isChecked)));
        styleForm(panel);
        final android.app.Dialog[] dialog={null};
        dialog[0]=transportForm(title,panel,all,()->{
            try{
                if(!dnsEditAllowed())return;
                TransportFields reset=catalog.transportFields(id);
                for(String key:keys){reset.values.remove(key);reset.override.remove(key);}
                if(keys==TransportFields.TLS)reset.echStaticDraft="";
                if(keys==TransportFields.FRAGMENT)reset.fragmentPacketsDraft="";
                if(keys==TransportFields.CDN){reset.cdnEndpoint="";reset.cdnTimeout=90;}
                ConnectionSettings next=reset.afterGroup(legacy,keys,false,keys==TransportFields.TLS?EchOptions.DEFAULT_DOH:legacy.echDoh);
                catalog.saveTransportFields(id,reset,next);dialog[0].dismiss();presetSaved(activeTransportProfile(id));showTransportFields(id,keys,title);
            }catch(RuntimeException invalid){importNotice(invalid.getMessage());}
        },()->{
            try{
                if(!dnsEditAllowed())return;
                for(String key:keys){String value=reads.get(key).get();if(value.isEmpty())fields.values.remove(key);else fields.values.put(key,value);if(overrides.get(key).isChecked())fields.override.add(key);else fields.override.remove(key);}
                if(cdnEndpoint[0]!=null){
                    fields.cdnEndpoint=cdnEndpoint[0].getText().toString().trim();
                    if(!fields.cdnEndpoint.isEmpty())fields.cdnTimeout=Integer.parseInt(cdnTimeout[0].getText().toString().trim());
                    if(cdnMode[0].getSelectedItemPosition()==1)fields.fronting();
                }
                if(echStatic[0]!=null){
                    String draft=echStatic[0].getText().toString().trim();
                    if(echMode[0].getSelectedItemPosition()==3)try{DpiOptions.ech(draft);}catch(Exception bad){throw new IllegalArgumentException("Некорректный ECHConfigList");}
                    fields.echStaticDraft=draft;
                }
                if(fragmentDraft[0]!=null)fields.fragmentPacketsDraft=fragmentDraft[0].getText().toString().trim();
                String doh=echResolver[0]!=null?echResolver[0].getText().toString():legacy.echDoh;
                ConnectionSettings next=fields.afterGroup(legacy,keys,genericFragment.isChecked(),doh);
                boolean changed=!originalFields.equals(fields.serialize())||!legacy.transportSignature().equals(next.transportSignature())||!legacy.echDoh.equals(next.echDoh)||legacy.echMode!=next.echMode;
                catalog.saveTransportFields(id,fields,next);dialog[0].dismiss();presetSaved(changed&&activeTransportProfile(id));
            }catch(RuntimeException invalid){importNotice(invalid.getMessage());}
        },true);
    }
    private static String transportFieldLabel(String key){
        switch(key){
            case "socketTcpFastOpen":return "TCP Fast Open";case "socketTcpMptcp":return "TCP Multipath";
            case "socketKeepAliveIdle":return "Keep Alive · idle (с)";case "socketKeepAliveInterval":return "Keep Alive · interval (с)";
            case "ech":return "Режим ECH";case "tlsFragment":return "TLS Fragment · sing-box";case "tlsRecordFragment":return "TLS Record Fragment · sing-box";
            case "tlsFragmentFallbackDelay":return "TLS fallback delay · sing-box";
            case "fragmentPackets":return "Пакеты · Xray";case "fragmentLength":return "Длина · Xray";case "fragmentInterval":return "Интервал · Xray";case "fragmentMaxSplit":return "MaxSplit · Xray";
            case "noiseLength":return "Размер Noise · Xray";case "noiseDelay":return "Интервал Noise · Xray";
            case "cdnHttp":return "Версия HTTP";case "cdnMode":return "Режим CDN";case "host":return "HTTP Host";case "sni":return "TLS SNI";default:return key;
        }
    }
    private ProfileCatalog.Use homeProfileUse(){
        return ConnectionMode.noVpnEnabled(this)?ProfileCatalog.Use.DIRECT:ProfileCatalog.Use.VPN;
    }
    private void refreshHomeProfileSelectors(){
        if(homeProfileSelectors==null)return;
        boolean visible=BuildConfig.SINGLE_APK_TUN&&(ConnectionMode.globalRouting(this)||ConnectionMode.noVpnEnabled(this));
        homeProfileSelectors.setVisibility(visible?View.VISIBLE:View.GONE);
        if(visible)refreshProfileSelectors(homeProfileSelectors,homeProfileUse());
    }
    private boolean canAssignTransport(ProfileCatalog.Use use){
        return canEditDnsSettings();
    }
    private void addProfileSelectors(LinearLayout parent,java.util.function.Supplier<ProfileCatalog.Use> use){
        LinearLayout row=box(false);row.setGravity(Gravity.CENTER_VERTICAL);
        Button value=routingButton("Транспорт  ▾",()->{});
        value.setTag("profile-choice-TRANSPORT");flex(row,value);
        value.setOnClickListener(v->{if(parent==homeProfileSelectors&&use.get()==ProfileCatalog.Use.VPN&&selectedTransportServer()!=null)showDpiProfileEditor(selectedTransportServer());else chooseAssignedTransport(use.get(),parent);});
        Button gear=button("⚙",MINT,PANEL);gear.setTag("profile-gear-TRANSPORT");
        gear.setContentDescription("Редактировать пресет транспорта");
        gear.setPadding(0,0,0,0);
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(dp(48),dp(48));lp.setMarginStart(dp(6));
        row.addView(gear,lp);
        gear.setOnClickListener(v->{
            if(!dnsEditAllowed())return;
            try{ProfileCatalog c=new ProfileCatalog(this);showNamedTransportProfile(parent==homeProfileSelectors&&use.get()==ProfileCatalog.Use.VPN?c.serverTransport(selectedTransportServer()):c.id(ProfileCatalog.Kind.TRANSPORT,use.get()));}
            catch(RuntimeException invalid){importNotice(invalid.getMessage());}
        });
        parent.addView(row,-1,-2);
    }
    private void refreshProfileSelectors(LinearLayout parent,ProfileCatalog.Use use){
        ProfileCatalog catalog=new ProfileCatalog(this);
        Button value=(Button)parent.findViewWithTag("profile-choice-TRANSPORT");
        Button gear=(Button)parent.findViewWithTag("profile-gear-TRANSPORT");
        value.setText("Транспорт: "+catalog.label(ProfileCatalog.Kind.TRANSPORT,(parent==homeProfileSelectors&&use==ProfileCatalog.Use.VPN?catalog.serverTransport(selectedTransportServer()):catalog.assignment(ProfileCatalog.Kind.TRANSPORT,use)))+"  ▾");
        value.setEnabled(canAssignTransport(use));gear.setEnabled(canEditDnsSettings());
    }
    private void chooseAssignedTransport(ProfileCatalog.Use use,LinearLayout parent){
        if(!canAssignTransport(use)){importNotice("Завершите текущие операции");return;}
        try{
            ProfileCatalog catalog=new ProfileCatalog(this);ProfileCatalog.Kind kind=ProfileCatalog.Kind.TRANSPORT;
            List<String> choices=new ArrayList<>(catalog.ids(kind));
            if(use==ProfileCatalog.Use.SCAN)choices.add(0,ProfileCatalog.INHERIT);
            String[] labels=choices.stream().map(id->catalog.label(kind,id)).toArray(String[]::new);
            new AlertDialog.Builder(this).setTitle(use.label+" · Транспорт").setSingleChoiceItems(labels,
                choices.indexOf(catalog.assignment(kind,use)),(d,i)->{
                    try{
                        if(!canAssignTransport(use))return;
                        boolean changed=!catalog.assignment(kind,use).equals(choices.get(i));
                        catalog.assign(kind,use,choices.get(i));
                        refreshProfileSelectors(parent,use);
                        Button method=(Button)parent.findViewWithTag("subscription-method");
                        if(method!=null)method.setText(subscriptionTransportLabel(new SettingsRepository(this)));
                        d.dismiss();render();
                        if(screen==3)renderRoutingScreen();
                        presetSaved(changed&&(use==liveTransportUse()||use==ProfileCatalog.Use.DIRECT||use==ProfileCatalog.Use.BYEDPI));
                    }catch(RuntimeException invalid){importNotice(invalid.getMessage());}
                }).setNegativeButton("Отмена",null).show();
        }catch(RuntimeException invalid){importNotice(invalid.getMessage());}
    }
    private void showProfileAssignments(){
        LinearLayout root=box(true);
        for(ProfileCatalog.Use use:ProfileCatalog.Use.values()){
            if(use==ProfileCatalog.Use.SUBSCRIPTIONS||use==ProfileCatalog.Use.BYEDPI||(use==ProfileCatalog.Use.WHITE&&!ConnectionMode.whitelistEnabled(this)))continue;
            LinearLayout card=routeCard(root);routeHeading(card,use.label,"",MINT);
            addProfileSelectors(card,()->use);refreshProfileSelectors(card,use);
        }
        ScrollView scroll=new ScrollView(this);scroll.addView(root);
        new AlertDialog.Builder(this).setTitle("Назначение профилей").setView(scroll).setNegativeButton("Закрыть",null).show();
    }
    private void showSubscriptionSettingsHome(){
        LinearLayout root=box(true);root.setPadding(dp(16),dp(8),dp(16),dp(12));
        SubscriptionConnection options=new SubscriptionConnection(this);
        final LinearLayout backupFields=box(true);
        Runnable connectionVisibility=()->{
            SubscriptionConnection.Mode mode=options.mode();
            backupFields.setVisibility(mode==SubscriptionConnection.Mode.AUTO||mode==SubscriptionConnection.Mode.BACKUP?View.VISIBLE:View.GONE);
        };
        Button type=routingButton("Подключение: "+options.mode().label+"  ▾",()->{});
        root.addView(type,-1,-2);
        type.setOnClickListener(v->{
            if(!profileEditAllowed())return;
            SubscriptionConnection.Mode[] modes=SubscriptionConnection.Mode.values();
            String[] labels=Arrays.stream(modes).map(m->m.label).toArray(String[]::new);
            new AlertDialog.Builder(this).setTitle("Тип подключения").setSingleChoiceItems(labels,options.mode().ordinal(),(d,i)->{
                if(!profileEditAllowed())return;options.saveMode(modes[i]);type.setText("Подключение: "+labels[i]+"  ▾");connectionVisibility.run();d.dismiss();
            }).setNegativeButton("Отмена",null).show();
        });
        addProfileSelectors(root,()->ProfileCatalog.Use.SUBSCRIPTIONS);
        refreshProfileSelectors(root,ProfileCatalog.Use.SUBSCRIPTIONS);
        settingsEntry(root,"HTTPS загрузки","Использовать параметры выбранного пресета",()->showPresetHttps(new SettingsRepository(this,SettingsRepository.Scope.VPN)));
        Button sources=routingButton("Резервные серверы: "+options.source().label+"  ▾",()->{});
        backupFields.addView(sources,-1,-2);
        Button selected=routingButton("Выбрать подписки…",()->showBackupSubscriptionChoices(options));
        selected.setVisibility(options.source()==SubscriptionConnection.Source.SELECTED?View.VISIBLE:View.GONE);backupFields.addView(selected,-1,-2);
        sources.setOnClickListener(v->{
            if(!profileEditAllowed())return;
            SubscriptionConnection.Source[] choices=SubscriptionConnection.Source.values();
            String[] labels=Arrays.stream(choices).map(m->m.label).toArray(String[]::new);
            new AlertDialog.Builder(this).setTitle("Резервные серверы").setSingleChoiceItems(labels,options.source().ordinal(),(d,i)->{
                if(!profileEditAllowed())return;options.saveSource(choices[i]);sources.setText("Резервные серверы: "+labels[i]+"  ▾");
                selected.setVisibility(choices[i]==SubscriptionConnection.Source.SELECTED?View.VISIBLE:View.GONE);d.dismiss();
            }).setNegativeButton("Отмена",null).show();
        });
        CheckBox verified=new CheckBox(this);verified.setText("Только проверенные резервные серверы");verified.setChecked(options.verifiedOnly());backupFields.addView(verified);
        CheckBox retry=new CheckBox(this);retry.setText("Перебирать резервные серверы при ошибке");retry.setChecked(options.retry());backupFields.addView(retry);
        root.addView(backupFields,-1,-2);connectionVisibility.run();
        verified.setEnabled(canEditDnsSettings());retry.setEnabled(canEditDnsSettings());
        verified.setOnCheckedChangeListener((v,on)->{if(profileEditAllowed())options.saveVerified(on);});
        retry.setOnCheckedChangeListener((v,on)->{if(profileEditAllowed())options.saveRetry(on);});
        root.addView(routeNote("Авто: при активном VPN — через его закрытый прокси; без VPN — выбранный транспорт, затем резервные серверы. Прокси VPN поддерживает HTTPS; несовместимые способы не заменяются автоматически. DNS разрешается по выбранному пресету в обычной сети."));
        ScrollView scroll=new ScrollView(this);scroll.addView(root);
        new AlertDialog.Builder(this).setTitle("Подписки").setView(scroll).setNegativeButton("Закрыть",null).show();
    }
    private void showBackupSubscriptionChoices(SubscriptionConnection options){
        if(!profileEditAllowed())return;
        List<SubscriptionSources.Entry> entries=app.subscriptionSources();
        entries.removeIf(e->e.type!=NodeType.VPN);
        String[] labels=new String[entries.size()];boolean[] selected=new boolean[entries.size()];
        java.util.Set<String> saved=options.selected();
        for(int i=0;i<entries.size();i++){labels[i]=entries.get(i).title;selected[i]=saved.contains(entries.get(i).id);}
        new AlertDialog.Builder(this).setTitle("Резервные подписки").setMultiChoiceItems(labels,selected,(d,i,on)->selected[i]=on)
            .setNegativeButton("Отмена",null).setPositiveButton("Сохранить",(d,w)->{
                if(!profileEditAllowed())return;
                java.util.Set<String> ids=new java.util.HashSet<>();for(int i=0;i<entries.size();i++)if(selected[i])ids.add(entries.get(i).id);options.saveSelected(ids);
            }).show();
    }
    private void showGeneralConnectionSettings(){
        LinearLayout root=box(true);SettingsRepository repo=new SettingsRepository(this,SettingsRepository.Scope.VPN);
        settingsEntry(root,"Ядро VPN",EngineManager.label(app.engines.mode()),()->showEngineChoice(false));
        if(BuildConfig.SINGLE_APK_TUN)settingsEntry(root,"Движок noVPN",EngineManager.label(app.engines.noVpnMode()),()->showEngineChoice(true));
        settingsEntry(root,"Стабильность","Восстановление и резервный сервер",()->{
            SettingsPage<RecoverySettings> page=recoveryPage(repo);settingsDialog(Collections.singletonList(page),0,()->repo.saveRecovery(page.read.get()),"Стабильность",()->false);
        });
        settingsEntry(root,"Балансировка","Автоматический выбор сервера",()->{
            SettingsPage<BalanceSettings> page=balancePage(repo);settingsDialog(Collections.singletonList(page),0,()->repo.saveBalance(page.read.get()),"Балансировка",()->false);
        });
        if(AwgSession.available(this))settingsEntry(root,"AmneziaWG","Импорт AWG-quick",this::showAmnezia);
        settingsEntry(root,"Системные настройки VPN","Always-on и Kill Switch",this::openVpnSettings);
        new AlertDialog.Builder(this).setTitle("Подключение").setView(root).setNegativeButton("Закрыть",null).show();
    }
    private void showUdpSettingsHome(){
        LinearLayout root=box(true);
        settingsEntry(root,"UDP VPN + ByeDPI",ByeDpiUdpPolicy.readVpn(ByeDpiCatalog.prefs(this)).label,this::showVpnByeDpiUdpPolicy);
        boolean noVpn=ConnectionMode.noVpnEnabled(this);
        ByeDpiUdpPolicy localPolicy=noVpn?ByeDpiUdpPolicy.readNoVpn(ByeDpiCatalog.prefs(this),ConnectionMode.explicitByeDpiEnabled(this),!"off".equals(RelaySettings.localMode(this))):ByeDpiUdpPolicy.read(ByeDpiCatalog.prefs(this));
        settingsEntry(root,noVpn?"UDP noVPN":"UDP локальных маршрутов",noVpn&&localPolicy==ByeDpiUdpPolicy.VPN?"Через релей":localPolicy.label,this::showModeUdpPolicy);
        settingsEntry(root,"Стратегия локального UDP",ByeDpiUdpStrategy.label(ByeDpiUdpStrategy.read(ByeDpiCatalog.prefs(this))),this::showModeUdpStrategy);
        new AlertDialog.Builder(this).setTitle("UDP / ByeDPI").setView(root).setNegativeButton("Закрыть",null).show();
    }
    private void refreshModeSettings(){if(screen==2&&settingsScreen!=null)renderModeSettings((LinearLayout)settingsScreen);}
    private void showSelectedTransport(){
        if(app.selected<0||app.selected>=app.profiles.size()){importNotice("Сначала выберите сервер");return;}
        showDpiProfileEditor(app.profiles.get(app.selected));
    }
    private String localRelayLabel(){
        String mode=RelaySettings.localMode(this);
        return RelaySettings.label(mode)+(localRelayUdp()?" · UDP":"");
    }
    private boolean localRelayUdp(){
        String mode=RelaySettings.localMode(this);
        if(RelaySettings.AUTO.equals(mode)){
            try{
                java.util.List<String> modes=RelaySettings.autoModes(this,true,true);
                if(modes.isEmpty())return false;
                for(String m:modes){RelaySettings cfg=RelaySettings.readLocal(this,m);if(cfg==null||!cfg.udp)return false;}
                return true;
            }catch(RuntimeException invalid){return false;}
        }
        if(!RelaySettings.API.equals(mode)&&!RelaySettings.DNS.equals(mode)&&!RelaySettings.ICMP.equals(mode)&&!RelaySettings.MASQUE.equals(mode)&&!RelaySettings.TURN.equals(mode)&&!RelaySettings.WEBRTC.equals(mode)&&!CloudRelay.mode(mode))return false;
        try{RelaySettings cfg=RelaySettings.readLocal(this,mode);return cfg!=null&&cfg.udp;}
        catch(RuntimeException invalid){return false;}
    }
    private String sharedRelayLabel(String id){
        if(!RelaySettings.enabled(this,id))return "Выключен";
        if(RelaySettings.shared(this,id)){
            String mode=RelaySettings.sharedMode(this,id);
            boolean vpn=!"off".equals(RelaySettings.vpnMode(this,false,id)),local=!"off".equals(RelaySettings.localMode(this,id));
            String label=RelaySettings.label(mode);
            if(RelaySettings.AUTO.equals(mode)){
                List<String> names=new ArrayList<>();
                for(String relay:RelaySettings.sharedOrder(this,id))names.add(RelaySettings.label(relay));
                if(!names.isEmpty())label+=" · "+String.join(" → ",names);
            }
            return label+(vpn!=local?(vpn?" · старый VPN":" · старый noVPN"):"");
        }
        String vpn=RelaySettings.legacyMode(this,id,"vpn"),white=RelaySettings.legacyMode(this,id,"whitelist"),local=RelaySettings.legacyMode(this,id,"whitelist_local");
        if("off".equals(vpn)&&"off".equals(white)&&"off".equals(local))return "Выключен";
        return "Старые настройки: VPN "+RelaySettings.label(vpn)+
            (!"off".equals(white)?" / "+RelaySettings.label(white):"")+" · noVPN "+RelaySettings.label(local);
    }
    private void relayProfileSaved(String id,Runnable changed){
        changed.run();render();
        presetSaved(activeTransportProfile(id));
    }
    private void formAdd(LinearLayout parent,View view,int top,int bottom){
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);
        lp.topMargin=dp(top);lp.bottomMargin=dp(bottom);parent.addView(view,lp);
    }
    private void setRelayFieldVisible(LinearLayout parent,EditText input,boolean visible){
        View row=(View)input.getParent();
        int index=parent.indexOfChild(row),state=visible?View.VISIBLE:View.GONE;
        row.setVisibility(state);
        if(index>0)parent.getChildAt(index-1).setVisibility(state);
    }
    private EditText relayPasteField(LinearLayout parent,String label,String hint,String value){
        TextView caption=text(label,14,INK,false);caption.setSingleLine(false);formAdd(parent,caption,0,4);
        LinearLayout row=box(false);
        EditText input=field(hint);input.setCompoundDrawablesRelative(null,null,null,null);input.setText(value);
        input.setPadding(dp(14),dp(10),dp(14),dp(10));row.addView(input,new LinearLayout.LayoutParams(0,-2,1));
        Button paste=button("📋",BLUE,PANEL);paste.setPadding(0,0,0,0);paste.setContentDescription("Вставить из буфера: "+label);
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(dp(48),dp(48));lp.setMarginStart(dp(8));row.addView(paste,lp);
        paste.setOnClickListener(v->pasteClipboard(input));formAdd(parent,row,0,8);return input;
    }
    private final class TransportDraft {
        final SettingsRepository settings; final String id;
        final List<String> originalApp,originalVpn,appOrder,vpnOrder,rows;
        final java.util.Map<String,RelaySettings> appRelays=new java.util.HashMap<>();
        final java.util.Map<String,RelaySettings.SharedRelay> vpnRelays=new java.util.HashMap<>();
        final SubscriptionFronting[] fronting={null};
        final boolean originalEnabled;boolean enabled;
        TransportDraft(SettingsRepository settings,String id){
            this.settings=settings;this.id=id;
            originalApp=settings.subscriptionPlan();originalVpn=RelaySettings.sharedOrder(MainActivity.this,id);
            appOrder=new ArrayList<>(originalApp);vpnOrder=new ArrayList<>(originalVpn);
            originalEnabled=RelaySettings.hasEnabledSetting(MainActivity.this,id)?RelaySettings.enabled(MainActivity.this,id):
                originalApp.stream().anyMatch(MainActivity.this::isRelayTransport)||!originalVpn.isEmpty()||
                !"off".equals(RelaySettings.legacyMode(MainActivity.this,id,"vpn"))||!"off".equals(RelaySettings.legacyMode(MainActivity.this,id,"whitelist"))||!"off".equals(RelaySettings.legacyMode(MainActivity.this,id,"whitelist_local"));
            enabled=originalEnabled;
            rows=new ArrayList<>();
            for(String mode:appOrder)rows.add(mode);
            for(String mode:vpnOrder)if(!rows.contains(mode))rows.add(mode);
        }
        boolean appChanged(){return !appOrder.equals(originalApp)||!appRelays.isEmpty()||fronting[0]!=null;}
        boolean vpnChanged(){return !vpnOrder.equals(originalVpn)||!vpnRelays.isEmpty();}
        void role(List<String> list,String mode,boolean enabled){
            if(enabled&&!list.contains(mode))list.add(mode);
            else if(!enabled)list.remove(mode);
        }
        void remove(String mode){rows.remove(mode);appOrder.remove(mode);vpnOrder.remove(mode);appRelays.remove(mode);vpnRelays.remove(mode);}
        void move(int from,int to){
            if(from==to||from<0||to<0||from>=rows.size()||to>=rows.size())return;
            String mode=rows.remove(from);rows.add(to,mode);
            // Only an explicit reorder changes the saved role priorities.
            for(List<String> role:Arrays.asList(appOrder,vpnOrder)){
                List<String> reordered=new ArrayList<>();
                for(String m:rows)if(role.contains(m))reordered.add(m);
                int next=0;
                for(int i=0;i<role.size();i++)role.set(i,reordered.get(next++));
            }
        }
    }
    private boolean isRelayTransport(String mode){return Arrays.asList(RelaySettings.AUTO_ORDER).contains(mode);}
    private void addWithPicker(LinearLayout parent,String label,Runnable manual,Runnable picker,int top,int bottom){
        LinearLayout row=box(false);row.setGravity(Gravity.CENTER_VERTICAL);
        flex(row,routingButton(label,manual));
        Button more=button("…",BLUE,PANEL);more.setPadding(0,0,0,0);more.setContentDescription("Выбрать из подписок");
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(dp(48),dp(48));lp.setMarginStart(dp(8));row.addView(more,lp);
        more.setOnClickListener(v->picker.run());formAdd(parent,row,top,bottom);
    }
    private void chooseUnifiedTransport(SettingsRepository settings,String id){
        if(!profileEditAllowed()||app.importing)return;
        TransportDraft draft=new TransportDraft(settings,id);
        LinearLayout panel=box(true);panel.setPadding(dp(16),dp(12),dp(16),dp(16));
        ScrollView scroll=new ScrollView(this);scroll.addView(panel);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Конструктор транспорта").setView(scroll)
            .setNegativeButton("Отмена",null).setPositiveButton("Сохранить",null).create();
        Runnable draw=new Runnable(){public void run(){
            panel.removeAllViews();
            CheckBox useRelays=transportOption(panel,"Использовать Relays",draft.enabled);
            useRelays.setOnCheckedChangeListener((v,on)->{draft.enabled=on;run();});
            if(!draft.enabled){formAdd(panel,routeNote("Настройки relay сохранены. HTTPS настраивается отдельно."),0,8);return;}
            formAdd(panel,routeNote("HTTPS используется для подписок; релеи — для подписок и VPN/noVPN. Перетаскивайте для изменения приоритета."),0,8);
            if(!RelaySettings.shared(MainActivity.this,id)&&(!"off".equals(RelaySettings.legacyMode(MainActivity.this,id,"vpn"))||
                    !"off".equals(RelaySettings.legacyMode(MainActivity.this,id,"whitelist"))||!"off".equals(RelaySettings.legacyMode(MainActivity.this,id,"whitelist_local"))))
                formAdd(panel,routeNote("Старые настройки VPN/noVPN сохранены. При изменении реле для VPN будет использован новый список."),0,8);
            for(int i=0;i<draft.rows.size();i++){
                final int index=i;String mode=draft.rows.get(i);
                LinearLayout item=box(true);item.setPadding(dp(8),dp(8),dp(8),dp(8));item.setBackground(shape(PANEL,14,EDGE));
                LinearLayout row=box(false);
                Button drag=button("☰",MUTED,PANEL);drag.setPadding(0,0,0,0);drag.setContentDescription("Переместить "+appTransportName(mode));row.addView(drag,dp(40),dp(48));
                TextView name=text(appTransportName(mode),15,INK,true);name.setSingleLine(false);flex(row,name);
                Button gear=button("⚙",BLUE,PANEL),remove=button("×",INK,PANEL);
                gear.setContentDescription("Настроить "+appTransportName(mode));remove.setContentDescription("Удалить "+appTransportName(mode));
                if(isRelayTransport(mode))for(Button b:new Button[]{gear,remove}){b.setPadding(0,0,0,0);row.addView(b,dp(40),dp(48));}
                item.addView(row,-1,-2);
                LinearLayout status=box(false);
                String roles=(draft.appOrder.contains(mode)?"Подписки · "+(draft.appOrder.indexOf(mode)+1):"")+
                    (draft.vpnOrder.contains(mode)?(draft.appOrder.contains(mode)?"  /  ":"")+"VPN/noVPN · "+(draft.vpnOrder.indexOf(mode)+1):"");
                TextView label=text(roles,12,MUTED,false);label.setSingleLine(false);flex(status,label);
                Button up=button("↑",INK,PANEL),down=button("↓",INK,PANEL);
                for(Button b:new Button[]{up,down}){b.setPadding(0,0,0,0);status.addView(b,dp(40),dp(40));}
                up.setContentDescription("Выше");down.setContentDescription("Ниже");up.setEnabled(index>0);down.setEnabled(index+1<draft.rows.size());
                up.setOnClickListener(v->{draft.move(index,index-1);run();});
                down.setOnClickListener(v->{draft.move(index,index+1);run();});
                item.addView(status,-1,-2);formAdd(panel,item,0,8);
                gear.setOnClickListener(v->editUnifiedTransport(draft,mode,this));
                if(isRelayTransport(mode))name.setOnClickListener(v->editUnifiedTransport(draft,mode,this));
                remove.setOnClickListener(v->{draft.remove(mode);run();});
                drag.setOnLongClickListener(v->v.startDragAndDrop(android.content.ClipData.newPlainText("transport",""),new View.DragShadowBuilder(item),mode,0));
                item.setOnDragListener((v,event)->{
                    if(!(event.getLocalState() instanceof String)||!draft.rows.contains((String)event.getLocalState()))return false;
                    switch(event.getAction()){
                        case DragEvent.ACTION_DRAG_STARTED:return true;
                        case DragEvent.ACTION_DRAG_ENTERED:v.setAlpha(0.65f);return true;
                        case DragEvent.ACTION_DRAG_EXITED:case DragEvent.ACTION_DRAG_ENDED:v.setAlpha(1f);return true;
                        case DragEvent.ACTION_DROP:v.setAlpha(1f);draft.move(draft.rows.indexOf((String)event.getLocalState()),index);panel.post(this);return true;
                        default:return true;
                    }
                });
            }
            addWithPicker(panel,"+ Добавить транспорт",()->{
                List<String> types=new ArrayList<>();
                for(String m:RelaySettings.AUTO_ORDER)if(!draft.rows.contains(m)&&(!CloudRelay.mode(m)||RelaySettings.S3.equals(m)))types.add(m);
                String[] labels=types.stream().map(RelaySettings::label).toArray(String[]::new);
                if(types.isEmpty()){importNotice("Все типы relay уже добавлены");return;}
                new AlertDialog.Builder(MainActivity.this).setTitle("Тип транспорта").setItems(labels,(d,i)->{
                    editUnifiedTransport(draft,types.get(i),this);
                }).setNegativeButton("Отмена",null).show();
            },()->choosePresetRelay(null,new HashSet<>(draft.rows),selected->{
                if(!profileEditAllowed()||app.importing)return;
                String mode=selected.mode;
                if(draft.rows.contains(mode))return;
                draft.appRelays.put(mode,RelaySettings.subscription(mode,selected.endpoint,selected.keyHex));
                draft.vpnRelays.put(mode,new RelaySettings.SharedRelay(RelaySettings.local(mode,selected.endpoint,selected.keyHex,false),selected));
                draft.role(draft.appOrder,mode,true);draft.role(draft.vpnOrder,mode,true);draft.rows.add(mode);run();
            }),8,8);
        }};
        draw.run();dialog.show();dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            if(!profileEditAllowed()||app.importing)return;
            try{
                if(draft.appOrder.isEmpty())throw new IllegalArgumentException("Оставьте хотя бы один транспорт для подписок");
                boolean appChanged=draft.appChanged(),vpnChanged=draft.vpnChanged();
                boolean relayChanged=draft.enabled!=draft.originalEnabled;
                if(!draft.enabled&&draft.appOrder.stream().allMatch(MainActivity.this::isRelayTransport))throw new IllegalArgumentException("Для отключения Relays сначала включите HTTPS для подписок");
                if(appChanged||vpnChanged||relayChanged){
                    android.content.SharedPreferences.Editor transaction=getSharedPreferences("igla_settings",MODE_PRIVATE).edit();
                    RelaySettings.writeEnabled(transaction,id,draft.enabled);
                    if(appChanged)settings.writeSubscriptionPlan(transaction,draft.appOrder,draft.appRelays,draft.fronting[0]);
                    if(vpnChanged)RelaySettings.writeSharedPlan(this,transaction,id,draft.vpnOrder,draft.vpnRelays);
                    if(!transaction.commit())throw new IllegalStateException("Не удалось сохранить транспорт");
                }
                dialog.dismiss();presetSaved((vpnChanged||relayChanged)&&activeTransportProfile(id));
            }catch(RuntimeException invalid){importNotice(invalid.getMessage());}
        });
    }
    private void showPresetHttps(SettingsRepository settings){
        List<String> original=settings.subscriptionPlan();
        boolean hasHttps=original.stream().anyMatch(m->!isRelayTransport(m));
        LinearLayout panel=box(true);panel.setPadding(dp(16),dp(12),dp(16),dp(12));
        CheckBox enabled=transportOption(panel,"HTTPS для загрузки подписок",hasHttps);
        LinearLayout details=box(true);
        formAdd(details,text("Текущий вариант: "+appTransportName(settings.commonHttpsMode()),14,INK,false),0,8);
        formAdd(details,routeNote("Использует ECH, HTTP, Fragmentation и ByeDPI из пресета. Приоритет меняется в «Релеи и HTTPS»."),0,8);
        if(hasHttps&&!original.contains(SettingsRepository.PRESET_HTTPS))
            formAdd(details,routeNote("При сохранении прежние варианты HTTPS объединяются в один вариант из пресета."),0,8);
        formAdd(panel,details,0,8);
        details.setVisibility(hasHttps?View.VISIBLE:View.GONE);
        enabled.setOnCheckedChangeListener((v,on)->details.setVisibility(on?View.VISIBLE:View.GONE));
        styleForm(panel);
        AlertDialog d=new AlertDialog.Builder(this).setTitle("HTTPS загрузки").setView(panel).setNegativeButton("Отмена",null).setPositiveButton("Сохранить",null).create();
        d.show();d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            if(!profileEditAllowed()||app.importing)return;
            try{
                List<String> plan=new ArrayList<>();
                for(String mode:original){
                    if(isRelayTransport(mode))plan.add(mode);
                    else if(enabled.isChecked()&&!plan.contains(SettingsRepository.PRESET_HTTPS))plan.add(SettingsRepository.PRESET_HTTPS);
                }
                if(enabled.isChecked()&&!plan.contains(SettingsRepository.PRESET_HTTPS))plan.add(SettingsRepository.PRESET_HTTPS);
                if(!RelaySettings.enabled(this,settings.subscriptionId())&&plan.stream().allMatch(MainActivity.this::isRelayTransport))throw new IllegalArgumentException("Сначала включите Relays или оставьте HTTPS");
                if(!plan.equals(original))settings.saveSubscriptionPlan(plan,Collections.emptyMap(),null);
                d.dismiss();presetSaved(false);
            }catch(RuntimeException invalid){importNotice(invalid.getMessage());}
        });
    }
    private void editUnifiedTransport(TransportDraft draft,String mode,Runnable redraw){
        if(!isRelayTransport(mode))return;
        try{
            RelaySettings sub=draft.appRelays.containsKey(mode)?draft.appRelays.get(mode):RelaySettings.readSubscription(this,mode,draft.id);
            RelaySettings.SharedRelay shared=draft.vpnRelays.containsKey(mode)?draft.vpnRelays.get(mode):RelaySettings.readShared(this,draft.id,mode);
            RelaySettings oldVpn=shared==null?null:shared.vpn,oldLocal=shared==null?null:shared.local;
            if(shared==null&&!RelaySettings.shared(this,draft.id)){
                oldVpn=RelaySettings.readLegacy(this,mode,"vpn",draft.id);
                if(oldVpn==null)oldVpn=RelaySettings.readLegacy(this,mode,"whitelist",draft.id);
                oldLocal=RelaySettings.readLegacy(this,mode,"whitelist_local",draft.id);
                if(oldVpn!=null&&oldLocal!=null&&(!oldVpn.endpoint.equals(oldLocal.endpoint)||!oldVpn.keyHex.equals(oldLocal.keyHex))){
                    importNotice("Старые VPN и noVPN relay имеют разные реквизиты; в общей форме используется VPN. Старые настройки останутся сохранены.");oldLocal=null;
                }
            }
            showUnifiedRelayForm(draft,mode,sub,oldVpn,oldLocal,redraw);
        }catch(RuntimeException invalid){importNotice(invalid.getMessage());}
    }
    private String relayEndpointLabel(String mode){
        return CloudRelay.mode(mode)?"S3 URL с ключами доступа":RelaySettings.WEBRTC.equals(mode)?"WebRTC HTTPS signaling URL":RelaySettings.TURN.equals(mode)?"TURN URL с учётными данными":RelaySettings.MASQUE.equals(mode)?"MASQUE CONNECT-UDP URL":RelaySettings.ICMP.equals(mode)?"Публичный IPv4 ICMP relay":RelaySettings.DNS.equals(mode)?"Делегированная DNS-зона":"HTTPS API";
    }
    private String relayEndpointHint(String mode){
        return CloudRelay.mode(mode)?CloudRelay.hint(mode):RelaySettings.WEBRTC.equals(mode)?"https://relay.example.org/v1/webrtc":RelaySettings.TURN.equals(mode)?"turn://user:password@IPv4:3478/IPv4:8445":RelaySettings.MASQUE.equals(mode)?"https://relay.example.org/.well-known/masque/udp/127.0.0.1/8444/":RelaySettings.ICMP.equals(mode)?"IPv4 сервера":RelaySettings.DNS.equals(mode)?"tunnel.example.org":"https://relay.example.org/v1/relay";
    }
    private void showManualRelay(){
        if(subscriptionChangeBlocked()||!importReady())return;
        String[] modes=RelaySettings.AUTO_ORDER;
        String[] labels=Arrays.stream(modes).map(RelaySettings::label).toArray(String[]::new);
        new AlertDialog.Builder(this).setTitle("Тип relay").setItems(labels,(d,i)->
            showUnifiedRelayForm(null,modes[i],null,null,null,()->{})).setNegativeButton("Отмена",null).show();
    }
    private void choosePresetRelay(String mode,java.util.function.Consumer<RelaySettings> apply){choosePresetRelay(mode,Collections.emptySet(),apply);}
    private void choosePresetRelay(String mode,Set<String> excluded,java.util.function.Consumer<RelaySettings> apply){
        try{
            List<String> labels=new ArrayList<>(),ids=new ArrayList<>();
            labels.add(NodeType.RELAY.allLabel);ids.add(NodeType.RELAY.viewId);
            for(SubscriptionSources.Entry entry:app.subscriptionSources()){
                if(entry.type!=NodeType.RELAY)continue;
                labels.add(entry.title);ids.add(entry.id);
            }
            new AlertDialog.Builder(this).setTitle("Выберите подписку Relays")
                .setItems(labels.toArray(new String[0]),(d,i)->{
                    try{
                        List<Profile> candidates=new ArrayList<>();
                        java.util.Map<Profile,RelaySettings> configs=new java.util.IdentityHashMap<>();
                        for(Profile profile:app.subscriptionProfiles(ids.get(i))){
                            try{
                                RelaySettings cfg=RelayNode.chainSettings(profile);
                                if((mode==null||mode.equals(cfg.mode))&&!excluded.contains(cfg.mode)){candidates.add(profile);configs.put(profile,cfg);}
                            }catch(RuntimeException unsupported){/* Not supported by this relay form. */}
                        }
                        showServerSearch(labels.get(i),candidates,()->choosePresetRelay(mode,excluded,apply),
                            profile->apply.accept(configs.get(profile)));
                    }catch(RuntimeException invalid){importNotice("Не удалось открыть список relay");}
                }).setNegativeButton("Отмена",null).show();
        }catch(RuntimeException invalid){importNotice("Не удалось открыть подписки Relays");}
    }
    private void showUnifiedRelayForm(TransportDraft draft,String mode,RelaySettings sub,RelaySettings oldVpn,RelaySettings oldLocal,Runnable redraw){
        RelaySettings shared=oldVpn!=null?oldVpn:oldLocal,base=shared!=null?shared:sub;
        if(RelaySettings.DNSTT.equals(mode)){showDnsttForm(draft,base,redraw);return;}
        boolean vpnUdpAllowed=RelaySettings.API.equals(mode)||RelaySettings.ICMP.equals(mode);
        LinearLayout panel=box(true);panel.setPadding(dp(16),dp(12),dp(16),dp(16));
        boolean newNode=draft==null||!draft.rows.contains(mode);
        EditText nodeName=newNode?relayPasteField(panel,"Название сервера","Необязательно",""):null;
        LinearLayout commonFields=box(true);
        Button fromList=newNode?null:button("Выбрать из списка Relays",BLUE,PANEL);
        if(fromList!=null)formAdd(panel,fromList,0,8);
        final boolean cloud=CloudRelay.mode(mode);
        final CloudRelay saved=cloud&&base!=null?CloudRelay.parse(mode,base.endpoint):null;
        Spinner provider=null;
        if(RelaySettings.S3.equals(mode)){
            formAdd(commonFields,text("Провайдер S3",14,INK,false),0,4);
            provider=new Spinner(this);
            provider.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,CloudRelay.PRESETS));
            formAdd(commonFields,provider,0,8);
        }
        final CloudRelay template=cloud?CloudRelay.parse(mode,CloudRelay.hint(mode).replace("ACCESS:SECRET","access:secret").replace("REGION","region").replace("ACCOUNT","account")):null;
        final boolean turn=RelaySettings.TURN.equals(mode);
        final TurnRelayEndpoint savedTurn=turn&&base!=null?TurnRelayEndpoint.parse(base.endpoint):null;
        final Spinner turnMode=turn?new Spinner(this):null;
        if(turn){
            formAdd(commonFields,text("Режим TURN",14,INK,false),0,4);
            turnMode.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,new String[]{"Авто","Стандартный TCP","UDP-туннель igLA"}));
            turnMode.setSelection(savedTurn==null||TurnRelayEndpoint.AUTO.equals(savedTurn.mode)?0:TurnRelayEndpoint.TCP.equals(savedTurn.mode)?1:2);
            formAdd(commonFields,turnMode,0,8);
        }
        EditText endpoint=relayPasteField(commonFields,"Сервер",cloud?"s3.example.org":turn?"IPv4:порт":relayEndpointHint(mode),cloud?(saved==null?template.host:saved.host):turn?(savedTurn==null?"":savedTurn.server):base==null?"":base.endpoint);
        EditText peer=turn?relayPasteField(commonFields,"Адрес relay","IPv4:порт",savedTurn==null?"":savedTurn.draftPeer):null;
        EditText login=turn?relayPasteField(commonFields,"Логин","Логин TURN",savedTurn==null?"":savedTurn.username):null;
        EditText password=turn?relayPasteField(commonFields,"Пароль","Пароль TURN",savedTurn==null?"":savedTurn.password):null;
        if(turn)((PasteField)password).maskSecret();
        EditText region=cloud?relayPasteField(commonFields,"Region","us-east-1",saved==null?template.region:saved.region):null;
        EditText bucket=cloud?relayPasteField(commonFields,"Bucket","bucket",saved==null?"":saved.bucket):null;
        EditText prefix=cloud?relayPasteField(commonFields,"Prefix","prefix",saved==null?"":saved.prefix):null;
        EditText access=cloud?relayPasteField(commonFields,"Access Key ID","Access Key",saved==null?"":saved.access):null;
        EditText secretKey=cloud?relayPasteField(commonFields,"Secret Access Key","Secret Key",saved==null?"":saved.secret):null;
        if(cloud)((PasteField)secretKey).maskSecret();
        if(provider!=null){
            final boolean[] initial={true};
            provider.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener(){
                public void onItemSelected(android.widget.AdapterView<?> p,View v,int i,long id){
                    if(initial[0]){initial[0]=false;return;}
                    CloudRelay next=CloudRelay.parse(mode,CloudRelay.presetHint(i).replace("ACCESS:SECRET","access:secret").replace("REGION","region").replace("ACCOUNT","account"));
                    endpoint.setText(next.host);region.setText(next.region);
                }
                public void onNothingSelected(android.widget.AdapterView<?> p){}
            });
        }
        EditText key=relayPasteField(commonFields,"Ключ шифрования relay","64 hex-символа",base==null?"":turn&&!savedTurn.draftKey.isEmpty()?savedTurn.draftKey:base.keyHex);
        formAdd(panel,commonFields,8,8);
        
        ((PasteField)key).maskSecret();
        CheckBox udpIngress=transportOption(panel,"UDP-вход (Hysteria2 / TUIC)",vpnUdpAllowed&&oldVpn!=null&&oldVpn.udp);
        udpIngress.setVisibility(draft!=null&&vpnUdpAllowed?View.VISIBLE:View.GONE);
        CheckBox udpLocal=transportOption(panel,"Поддержка UDP через relay",(oldLocal!=null&&oldLocal.udp)||(turn&&savedTurn!=null&&savedTurn.draftUdp));
        if(turn){
            Runnable visibility=()->{
                int i=turnMode.getSelectedItemPosition();
                // Each paste field is a pair of rows (label and input).
                setRelayFieldVisible(commonFields,peer,i!=1);
                setRelayFieldVisible(commonFields,key,i!=1);
                udpLocal.setVisibility(i==2?View.VISIBLE:View.GONE);
            };
            turnMode.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener(){
                public void onItemSelected(android.widget.AdapterView<?> p,View v,int i,long id){visibility.run();}
                public void onNothingSelected(android.widget.AdapterView<?> p){}
            });
            visibility.run();
        }
        if(fromList!=null)fromList.setOnClickListener(v->choosePresetRelay(mode,selected->{
            if(cloud){
                CloudRelay cfg=CloudRelay.parse(mode,selected.endpoint);
                endpoint.setText(cfg.host);region.setText(cfg.region);bucket.setText(cfg.bucket);
                prefix.setText(cfg.prefix);access.setText(cfg.access);secretKey.setText(cfg.secret);
            }else if(turn){
                TurnRelayEndpoint cfg=TurnRelayEndpoint.parse(selected.endpoint);
                turnMode.setSelection(TurnRelayEndpoint.AUTO.equals(cfg.mode)?0:TurnRelayEndpoint.TCP.equals(cfg.mode)?1:2);
                endpoint.setText(cfg.server);peer.setText(cfg.draftPeer);login.setText(cfg.username);password.setText(cfg.password);
            }else endpoint.setText(selected.endpoint);
            TurnRelayEndpoint selectedTurn=turn?TurnRelayEndpoint.parse(selected.endpoint):null;
            key.setText(turn&&!selectedTurn.draftKey.isEmpty()?selectedTurn.draftKey:selected.keyHex);udpLocal.setChecked(selected.udp||(turn&&selectedTurn.draftUdp));
        }));
        styleForm(panel);
        ScrollView scroll=new ScrollView(this);scroll.addView(panel);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle(RelaySettings.label(mode)).setView(scroll)
            .setNegativeButton("Отмена",null).setPositiveButton("Готово",null).create();
        dialog.show();dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            if(draft==null?!importReady():!profileEditAllowed()||app.importing)return;
            try{
                String address=endpoint.getText().toString(),secret=key.getText().toString();
                if(cloud){
                    try{address=new java.net.URI("s3",access.getText().toString().trim()+":"+secretKey.getText().toString(),address.trim(),-1,"/"+bucket.getText().toString().trim()+"/"+prefix.getText().toString().trim(),"region="+region.getText().toString().trim(),null).toASCIIString();}
                    catch(java.net.URISyntaxException invalid){throw new IllegalArgumentException("Проверьте параметры S3");}
                }
                if(turn){
                    try{
                        String[] server=address.trim().split(":",-1);
                        if(server.length!=2)throw new IllegalArgumentException();
                        int choice=turnMode.getSelectedItemPosition();
                        String peerValue=peer.getText().toString().trim(),relayPeer=choice==1?"":peerValue;
                        String dormantKey=relayPeer.isEmpty()?secret:"";
                        if(relayPeer.isEmpty())secret="";
                        String turnChoice=choice==0?"auto":choice==1?"tcp":"udp";
                        address=new java.net.URI("turn",login.getText().toString()+":"+password.getText().toString(),server[0],Integer.parseInt(server[1]),relayPeer.isEmpty()?"":"/"+relayPeer,TurnRelayEndpoint.draftQuery(turnChoice,peerValue,dormantKey,udpLocal.isChecked()),null).toASCIIString();
                    }catch(Exception invalid){throw new IllegalArgumentException("Проверьте сервер, порт и учётные данные TURN");}
                }
                RelaySettings nextSub=RelaySettings.subscription(mode,address,secret);
                RelaySettings input=RelaySettings.local(mode,address,secret,vpnUdpAllowed&&udpIngress.isChecked());
                RelaySettings.SharedRelay nextShared=new RelaySettings.SharedRelay(input,RelaySettings.local(mode,address,secret,(!turn||turnMode.getSelectedItemPosition()==2)&&udpLocal.isChecked()));
                if(newNode)app.addManualNode(RelayNode.create(nextShared.local,nodeName.getText().toString().trim()));
                if(draft==null){openSavedSubscription(SubscriptionSources.addedId(NodeType.RELAY),dialog);return;}
                draft.appRelays.put(mode,nextSub);
                draft.vpnRelays.put(mode,nextShared);
                draft.role(draft.appOrder,mode,true);draft.role(draft.vpnOrder,mode,true);
                if(!draft.rows.contains(mode))draft.rows.add(mode);
                dialog.dismiss();redraw.run();
            }catch(RuntimeException invalid){importNotice(invalid.getMessage());}
        });
    }
    private void showDnsttForm(TransportDraft draft,RelaySettings base,Runnable redraw){
        DnsttEndpoint saved=base==null?null:DnsttEndpoint.parse(base.endpoint);
        LinearLayout panel=box(true);panel.setPadding(dp(16),dp(12),dp(16),dp(16));
        boolean newNode=draft==null||!draft.rows.contains(RelaySettings.DNSTT);
        EditText nodeName=newNode?relayPasteField(panel,"Название сервера","Необязательно",""):null;
        Button fromList=newNode?null:button("Выбрать из списка Relays",BLUE,PANEL);
        if(fromList!=null)formAdd(panel,fromList,0,8);
        EditText zone=relayPasteField(panel,"DNS-зона","t.example.org",saved==null?"":saved.zone);
        panel.addView(routeNote("DNS-транспорт"));
        Spinner dnsTransport=new Spinner(this);
        dnsTransport.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,
            new String[]{"Авто (UDP → DoH → DoT)","UDP · 53","DoH · 443","DoT · 853"}));
        dnsTransport.setSelection(saved==null?0:saved.transport.ordinal());formAdd(panel,dnsTransport,0,8);
        EditText resolver=relayPasteField(panel,"DNS resolver (IP)","Необязательно",saved==null?"":saved.resolver);
        formAdd(panel,routeNote("Без IP: UDP использует DNS сети, DoH/DoT — Cloudflare (1.1.1.1). С IP все выбранные транспорты используют этот адрес."),0,8);
        EditText pubkey=relayPasteField(panel,"Публичный ключ DNSTT","64 hex-символа",base==null?"":base.keyHex);
        EditText user=relayPasteField(panel,"SSH логин","Пользователь SSH",saved==null?"":saved.user);
        EditText pass=relayPasteField(panel,"SSH пароль","Пароль SSH",saved==null?"":saved.password);
        ((PasteField)pass).maskSecret();
        EditText pin=relayPasteField(panel,"Отпечаток SSH сервера","SHA256:…",saved==null?"":saved.fingerprint);
        if(fromList!=null)fromList.setOnClickListener(v->choosePresetRelay(RelaySettings.DNSTT,selected->{
            DnsttEndpoint cfg=DnsttEndpoint.parse(selected.endpoint);
            zone.setText(cfg.zone);resolver.setText(cfg.resolver);dnsTransport.setSelection(cfg.transport.ordinal());pubkey.setText(selected.keyHex);
            user.setText(cfg.user);pass.setText(cfg.password);pin.setText(cfg.fingerprint);
        }));
        if(!DnsttCarrier.available(this))formAdd(panel,text("DNSTT отсутствует в этой сборке",14,INK,false),8,8);
        styleForm(panel);
        ScrollView scroll=new ScrollView(this);scroll.addView(panel);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("DNSTT + SSH").setView(scroll)
            .setNegativeButton("Отмена",null).setPositiveButton("Готово",null).create();
        dialog.show();dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            if(draft==null?!importReady():!profileEditAllowed()||app.importing)return;
            try{
                String mode=RelaySettings.DNSTT;
                String address=new DnsttEndpoint(zone.getText().toString(),resolver.getText().toString(),user.getText().toString(),pass.getText().toString(),pin.getText().toString(),DnsttEndpoint.Transport.values()[dnsTransport.getSelectedItemPosition()]).encode();
                String key=pubkey.getText().toString();
                RelaySettings sub=RelaySettings.subscription(mode,address,key);
                RelaySettings local=RelaySettings.local(mode,address,key,false);
                if(newNode)app.addManualNode(RelayNode.create(local,nodeName.getText().toString().trim()));
                if(draft==null){openSavedSubscription(SubscriptionSources.addedId(NodeType.RELAY),dialog);return;}
                draft.appRelays.put(mode,sub);
                draft.vpnRelays.put(mode,new RelaySettings.SharedRelay(local,local));
                draft.role(draft.appOrder,mode,true);draft.role(draft.vpnOrder,mode,true);
                if(!draft.rows.contains(mode))draft.rows.add(mode);
                dialog.dismiss();redraw.run();
            }catch(RuntimeException invalid){importNotice(invalid.getMessage());}
        });
    }
    private void showVpnByeDpiUdpPolicy(){
        if(!canChangeMode()){importNotice("Завершите текущие операции");return;}
        android.content.SharedPreferences prefs=ByeDpiCatalog.prefs(this);
        ByeDpiUdpPolicy[] choices={ByeDpiUdpPolicy.VPN,ByeDpiUdpPolicy.DIRECT,ByeDpiUdpPolicy.BLOCK};
        String[] labels=java.util.Arrays.stream(choices).map(p->p.label).toArray(String[]::new);
        new AlertDialog.Builder(this).setTitle("UDP · VPN + ByeDPI")
            .setSingleChoiceItems(labels,ByeDpiUdpPolicy.readVpn(prefs).ordinal(),(d,i)->{
                d.dismiss();if(!canChangeMode())return;
                choices[i].saveVpn(prefs);refreshModeSettings();render();
                if(modeReconnectPending()&&ConnectionMode.read(this)==ConnectionMode.COMBINED)reconnectMode();
            }).setNegativeButton("Отмена",null).show();
    }
    private void showModeUdpPolicy(){
        if(!canEditRoutingNow()){importNotice("Завершите текущие операции");return;}
        android.content.SharedPreferences prefs=ByeDpiCatalog.prefs(this);
        final boolean noVpn=ConnectionMode.noVpnEnabled(this);
        final boolean dpi=ConnectionMode.explicitByeDpiEnabled(this);
        final boolean relay=!"off".equals(RelaySettings.localMode(this));
        ByeDpiUdpPolicy[] policies=noVpn?(dpi?new ByeDpiUdpPolicy[]{ByeDpiUdpPolicy.DIRECT,ByeDpiUdpPolicy.BYEDPI,ByeDpiUdpPolicy.BLOCK}:
            relay?new ByeDpiUdpPolicy[]{ByeDpiUdpPolicy.DIRECT,ByeDpiUdpPolicy.VPN,ByeDpiUdpPolicy.BLOCK}:new ByeDpiUdpPolicy[]{ByeDpiUdpPolicy.DIRECT,ByeDpiUdpPolicy.BLOCK}):ByeDpiUdpPolicy.values();
        String[] labels=java.util.Arrays.stream(policies).map(p->noVpn&&p==ByeDpiUdpPolicy.VPN?"Через релей":p.label).toArray(String[]::new);
        ByeDpiUdpPolicy current=noVpn?ByeDpiUdpPolicy.readNoVpn(prefs,dpi,relay):ByeDpiUdpPolicy.read(prefs);
        new AlertDialog.Builder(this).setTitle(noVpn?"Маршрут UDP · noVPN":"Маршрут UDP · общий")
            .setSingleChoiceItems(labels,java.util.Arrays.asList(policies).indexOf(current),(d,i)->{
                d.dismiss();if(!canEditRoutingNow())return;
                if(modeReconnectPending()&&ConnectionMode.read(this)==ConnectionMode.ONLY&&policies[i]==ByeDpiUdpPolicy.VPN&&
                    (app.selected<0||app.selected>=app.profiles.size()||!ByeDpiUdpPolicy.supports(app.profiles.get(app.selected)))){
                    importNotice("Выберите совместимый сервер для UDP");return;
                }
                if(noVpn)policies[i].saveNoVpn(prefs);else policies[i].save(prefs);
                refreshModeSettings();render();if(modeReconnectPending()&&ConnectionMode.read(this)!=ConnectionMode.COMBINED)reconnectMode();
            }).setNegativeButton("Отмена",null).show();
    }
    private void showModeUdpStrategy(){
        if(!canEditRoutingNow()){importNotice("Завершите текущие операции");return;}
        android.content.SharedPreferences prefs=ByeDpiCatalog.prefs(this);
        String[] labels=new String[23];for(int i=0;i<labels.length;i++)labels[i]=ByeDpiUdpStrategy.label(i-2);
        new AlertDialog.Builder(this).setTitle("Стратегия локального UDP · общая")
            .setSingleChoiceItems(labels,ByeDpiUdpStrategy.read(prefs)+2,(d,i)->{
                d.dismiss();if(!canEditRoutingNow())return;
                ByeDpiUdpStrategy.save(prefs,i-2);refreshModeSettings();render();if(modeReconnectPending()&&ConnectionMode.read(this)!=ConnectionMode.COMBINED)reconnectMode();
            }).setNegativeButton("Отмена",null).show();
    }
    private SettingsRepository.Scope activeSettingsScope(){return ConnectionMode.whitelistEnabled(this)?SettingsRepository.Scope.WHITELIST:ConnectionMode.noVpnEnabled(this)?(ConnectionMode.explicitByeDpiEnabled(this)?SettingsRepository.Scope.BYEDPI:SettingsRepository.Scope.DIRECT):SettingsRepository.Scope.VPN;}
    private String scopeTitle(SettingsRepository.Scope scope){return scope==SettingsRepository.Scope.WHITELIST?"Настройки белых списков":scope==SettingsRepository.Scope.BYEDPI?"Настройки ByeDPI":"Настройки VPN";}
    private void showModeDns(boolean whitelist){showModeDns(whitelist?SettingsRepository.Scope.WHITELIST:SettingsRepository.Scope.VPN);}
    private void showModeDns(SettingsRepository.Scope scope){
        SettingsRepository repo=new SettingsRepository(this,scope);
        SettingsPage<DnsSettings> page=dnsPage(repo);
        settingsDialog(Collections.singletonList(page),0,()->repo.saveDns(page.read.get()),scopeTitle(scope),()->scope==activeSettingsScope());
    }
    private void showLocalNetwork(boolean whitelist){showLocalNetwork(whitelist?SettingsRepository.Scope.WHITELIST:SettingsRepository.Scope.VPN);}
    private void showLocalNetwork(SettingsRepository.Scope scope){
        SettingsRepository repo=new SettingsRepository(this,scope);ConnectionSettings initial=scope==SettingsRepository.Scope.BYEDPI?repo.connectionForPureByeDpi():repo.connection();
        LinearLayout form=box(true);
        EditText mtu=dpiField(form,"MTU (1280–1500)","1500",String.valueOf(initial.mtu));
        mtu.setInputType(InputType.TYPE_CLASS_NUMBER);
        CheckBox sniff=new CheckBox(this);sniff.setText("Sniffing");sniff.setChecked(initial.sniff);form.addView(sniff);
        Spinner ip=new Spinner(this);ip.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,new String[]{"IPv4 + IPv6","Только IPv4","Только IPv6"}));ip.setSelection(initial.ipMode.ordinal());form.addView(ip);
        CheckBox udp=new CheckBox(this);udp.setText("Разрешить UDP");udp.setChecked(initial.allowUdp);form.addView(udp);
        SettingsPage<ConnectionSettings> page=new SettingsPage<>("Локальная сеть / TUN","Настройки локального ядра и TUN. Независимый tun2socks требует dual stack, DNS сети и UDP. Настройки удалённого TLS здесь не меняются.",form,()->new ConnectionSettings(
            Integer.parseInt(mtu.getText().toString().trim()),initial.probeSeconds,sniff.isChecked(),initial.keepAlive,initial.keepIdle,initial.keepInterval,
            initial.tfo,initial.mux,initial.fragment,initial.noise,ConnectionSettings.IpMode.values()[ip.getSelectedItemPosition()],udp.isChecked(),initial.visionUdp443,
            initial.fragmentPackets,initial.fragmentLength,initial.fragmentInterval,initial.noiseLength,initial.noiseDelay,initial.echMode,initial.echDoh));
        settingsDialog(Collections.singletonList(page),0,()->repo.saveConnection(page.read.get()),scopeTitle(scope),()->scope==activeSettingsScope());
    }
    private boolean canResetVpnSettings(){return app.state==State.IDLE&&!app.importing&&!app.checking&&!app.speedChecking&&!GatewaySharingService.blocksVpn(this);}
    private void confirmResetVpnSettings(){
        if(!canResetVpnSettings()){importNotice("Отключите VPN и завершите текущие операции");return;}
        new AlertDialog.Builder(this).setTitle("Вернуть настройки по умолчанию?")
            .setMessage("Будут сброшены режимы, профили транспорта и DNS, настройки подписок, ядро, маршрутизация (включая правила приложений и сайтов), восстановление, балансировка, цепочки, режим UDP ByeDPI и автозамер скорости. Серверы, подписки, индивидуальные параметры серверов, оформление и системные настройки Android останутся без изменений.")
            .setNegativeButton("Отмена",null).setPositiveButton("Вернуть",(d,w)->{
                if(!canResetVpnSettings()){importNotice("Завершите текущие операции");return;}
                try{
                    new SettingsRepository(this).resetDefaults();ProfileCatalog.clear(this);
                    new SettingsRepository(this,SettingsRepository.Scope.BYEDPI).initializeModeProfile();
                    ByeDpiUdpPolicy.VPN.save(ByeDpiCatalog.prefs(this));
                    ByeDpiUdpPolicy.VPN.saveVpn(ByeDpiCatalog.prefs(this));
                    ByeDpiUdpStrategy.save(ByeDpiCatalog.prefs(this),ByeDpiUdpStrategy.SHARED);
                    ByeDpiUdpStrategy.forget(ByeDpiCatalog.prefs(this));
                    ConnectionMode.saveWhitelist(this,false,false);
                    ConnectionMode.saveVpnByeDpi(this,false);
                    ByeDpiCatalog.prefs(this).edit().remove(SubscriptionByeDpi.PRESET).putString(ByeDpiPresets.VPN_CONNECTION,"").putString(ByeDpiPresets.CONNECTION,"").putString(ByeDpiPresets.SCAN,"").putBoolean("catalog_auto",true).putBoolean("auto_select",true).apply();
                    if(app.engines.available(EngineManager.AUTO))app.engines.mode(EngineManager.AUTO);
                    ProfileCatalog.clear(this);refreshModeSettings();render();importNotice("Настройки восстановлены");
                }catch(Exception e){importNotice("Не удалось вернуть настройки");}
            }).show();
    }
    private View header() {
        LinearLayout header = box(true);
        homeSection=box(true);homeSection.setPadding(0,dp(6),0,dp(10));
        FrameLayout card = new FrameLayout(this);
        landscape = new IglaBrandBackdrop(this,palette.light);
        card.setBackground(shape(PANEL,24,EDGE));card.setClipToOutline(true);
        card.setElevation(dp(palette.light?2:0));card.addView(landscape, -1, -1);
        LinearLayout labels = box(true);
        labels.setGravity(Gravity.CENTER_HORIZONTAL);labels.setPadding(dp(14),dp(12),dp(14),dp(16));
        status = text("", compact ? 26 : 28, INK, true);
        status.setTag("home-connection-status");
        status.setSingleLine(true);
        status.setMaxLines(1);
        status.setEllipsize(TextUtils.TruncateAt.END);
        status.setPadding(0,dp(4),0,dp(4));
        status.setGravity(Gravity.CENTER);labels.addView(status,-1,-2);
        homeStatus=detailLine(labels,"",12);homeStatus.setGravity(Gravity.CENTER);homeStatus.setTextColor(MUTED);homeStatus.setSingleLine(true);homeStatus.setMaxLines(1);homeStatus.setEllipsize(TextUtils.TruncateAt.END);homeStatus.setAutoSizeTextTypeUniformWithConfiguration(8,12,1,android.util.TypedValue.COMPLEX_UNIT_SP);homeStatus.setLayoutParams(new LinearLayout.LayoutParams(-1,dp(30)));homeStatus.setTypeface(android.graphics.Typeface.DEFAULT);
        power=new VpnPowerButton(this);
        power.setTag("vpn-power");power.setContentDescription("Подключить VPN");
        power.setOnClickListener(v->{
            if(app.systemAlwaysOn){openVpnSettings();return;}
            if(app.state==State.ACTIVE||app.state==State.STARTING||app.state==State.SWITCHING||app.state==State.STOPPING){disconnect();return;}
            if(app.state==State.IDLE&&canPowerConnect()&&canChoose()&&!app.checking){checkOnly=false;autoPending=false;scanPending=false;requestVpn();}
            else if(app.profiles.isEmpty())importNotice("Добавьте сервер из буфера");
        });
        int powerSize=dp(Math.min(compact?176:196,Math.max(128,getResources().getConfiguration().screenWidthDp-86)));
        LinearLayout.LayoutParams pp=new LinearLayout.LayoutParams(powerSize,powerSize);pp.gravity=Gravity.CENTER_HORIZONTAL;pp.setMargins(0,dp(4),0,dp(4));labels.addView(power,pp);
        heroName = text("",13,MUTED,false);heroName.setGravity(Gravity.CENTER);
        labels.addView(heroName,-1,-2);heroName.setVisibility(View.GONE);
        card.addView(labels, -1, -2);
        addCard(homeSection,card);
        homeRoutingPreset=routingButton("Пресет маршрутизации  ▾",this::chooseHomeRoutingPreset);
        homeRoutingPreset.setTag("home-routing-preset");homeRoutingPreset.setSingleLine(false);
        addCard(homeSection,homeRoutingPreset);
        homeProfileSelectors=box(true);
        homeProfileSelectors.setPadding(dp(12),dp(8),dp(12),dp(8));
        homeProfileSelectors.setBackground(shape(PANEL,18,EDGE));
        addProfileSelectors(homeProfileSelectors,this::homeProfileUse);
        addCard(homeSection,homeProfileSelectors);
        modeInfo=text("",12,MUTED,false);modeInfo.setSingleLine(false);
        modeInfo.setPadding(dp(8),0,dp(8),dp(5));homeSection.addView(modeInfo,-1,-2);modeInfo.setVisibility(View.GONE);
        LinearLayout chosen=infoCard("Сервер");homeServerCard=chosen;homeServer=detailLine(chosen,"—",17);chosen.setOnClickListener(v->showScreen(1));chosen.setClickable(true);chosen.setFocusable(true);addCard(homeSection,chosen);
        LinearLayout protocol=infoCard("Протокол / ядро");
        homeProtocol=detailLine(protocol,"—",16);
        engineChoice=button("Ядро ▾",MINT,SELECTED);
        engineChoice.setTag("home-engine-choice");
        engineChoice.setContentDescription("Выбрать ядро VPN");
        engineChoice.setOnClickListener(v->showEngineChoice());
        LinearLayout.LayoutParams engineParams=new LinearLayout.LayoutParams(-1,-2);
        engineParams.topMargin=dp(8);
        protocol.addView(engineChoice,engineParams);
        addCard(homeSection,protocol);
        LinearLayout measured=infoCard("Последняя проверка скорости и задержки");
        homeMeasured=detailLine(measured,"Нет измерений",15);homeMeasured.setSingleLine(true);homeMeasured.setMaxLines(1);homeMeasured.setAutoSizeTextTypeUniformWithConfiguration(8,15,1,android.util.TypedValue.COMPLEX_UNIT_SP);
        homeSpeed=button("Проверить скорость",MINT,SELECTED);homeSpeed.setTag("home-speed");
        homeSpeed.setOnClickListener(v->{
            if(app.state!=State.ACTIVE||app.active<0)return;
            try{startService(new Intent(this,TunnelService.class).setAction(app.speedChecking?TunnelService.CANCEL_SPEED:TunnelService.SPEED));}
            catch(RuntimeException failure){importNotice("Не удалось запустить замер");}
        });
        measured.addView(homeSpeed,-1,-2);homeSpeed.setVisibility(View.GONE);
        addCard(homeSection,measured);
        LinearLayout sharingCard=box(true);
        sharingCard.setBackground(shape(PANEL,18,EDGE));
        sharingCard.setPadding(dp(12),dp(10),dp(12),dp(10));
        LinearLayout shareRow=box(false);
        transparentShare=button("Раздача VPN",MINT,SELECTED);transparentShare.setTag("gateway-sharing");
        transparentShare.setOnClickListener(v->toggleGateway());
        transparentShare.setOnLongClickListener(v->{openGatewayOptions();return true;});
        flex(shareRow,transparentShare);
        Space shareGap=new Space(this);shareRow.addView(shareGap,dp(8),1);
        Button details=button("⋯",BLUE,BG);details.setContentDescription("Настройки раздачи");details.setOnClickListener(v->openGatewayOptions());shareRow.addView(details,dp(48),dp(44));
        sharingCard.addView(shareRow,-1,dp(44));
        gatewayTraffic=text("Wi-Fi / USB · через активный VPN",12,MUTED,false);gatewayTraffic.setPadding(dp(4),dp(6),dp(4),0);gatewayTraffic.setSingleLine(false);sharingCard.addView(gatewayTraffic);
        homeGatewayTotal=detailLine(sharingCard,"Трафик раздачи: —",13);
        gatewayGraph=new GatewayTrafficGraph(this);sharingCard.addView(gatewayGraph,-1,dp(48));gatewayGraph.setVisibility(View.GONE);
        LinearLayout.LayoutParams shareParams=new LinearLayout.LayoutParams(-1,-2);shareParams.setMargins(0,dp(10),0,dp(4));homeSection.addView(sharingCard,shareParams);

        // Legacy manual proxy remains available from the sharing options menu.
        share=button("Прокси-раздача",MINT,PANEL);share.setTag("share-vpn");share.setOnClickListener(v->showSharing());
        LinearLayout serverHeading=box(true);
        HorizontalScrollView chipScroll=new HorizontalScrollView(this);
        chipScroll.setHorizontalScrollBarEnabled(false);
        categoryChips=box(false);
        chipScroll.addView(categoryChips,new HorizontalScrollView.LayoutParams(-2,-2));
        serverHeading.addView(chipScroll,-1,-2);
        LinearLayout.LayoutParams headingParams=new LinearLayout.LayoutParams(-1,-2);headingParams.topMargin=dp(8);headingParams.bottomMargin=dp(8);header.addView(serverHeading,headingParams);
        LinearLayout searchRow=box(false);
        protocolChoice=button("Тип: все ▾",BLUE,PANEL);
        protocolChoice.setTag("server-protocol-choice");protocolChoice.setOnClickListener(v->showProtocolChoice());
        protocolChoice.setSingleLine(true);
        protocolChoice.setTextSize(12);
        protocolChoice.setPadding(dp(8),0,dp(8),0);
        protocolChoice.setEllipsize(TextUtils.TruncateAt.END);
        protocolChoice.setAutoSizeTextTypeUniformWithConfiguration(10,12,1,android.util.TypedValue.COMPLEX_UNIT_SP);
        protocolChoice.setContentDescription("Тип протокола");
        filter = field("Поиск");
        filter.setTag("server-search");filter.setContentDescription("Поиск по названию или протоколу");
        filter.setFocusable(true);filter.setFocusableInTouchMode(true);
        filter.setInputType(InputType.TYPE_CLASS_TEXT);
        filter.setSingleLine(true);
        filter.setImeOptions(android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH);
        filter.setShowSoftInputOnFocus(true);
        filter.setOnClickListener(v->{
            if(subscriptionScanLocked()&&app.scanProfileId!=null){lastScanFocus="";markScanInteraction();}
            if(filter.requestFocus())filter.post(()->{
                if(screen==1&&filter.hasFocus()&&filter.isShown()){
                    android.view.inputmethod.InputMethodManager ime=getSystemService(android.view.inputmethod.InputMethodManager.class);
                    if(ime!=null)ime.showSoftInput(filter,android.view.inputmethod.InputMethodManager.SHOW_IMPLICIT);
                }
            });
        });
        filter.setOnEditorActionListener((v, action, event) -> {
            filter.clearFocus();
            getSystemService(android.view.inputmethod.InputMethodManager.class)
                    .hideSoftInputFromWindow(filter.getWindowToken(), 0);
            return true;
        });
        filter.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            public void onTextChanged(CharSequence s, int start, int before, int count) {}
            public void afterTextChanged(Editable s) { if(adapter!=null&&displayed!=null){serverPage=0;renderSources();adapter.rebuild();} }
        });
        searchRow.addView(filter,new LinearLayout.LayoutParams(0,dp(48),1));
        LinearLayout.LayoutParams typeParams=new LinearLayout.LayoutParams(dp(132),dp(48));
        typeParams.setMarginStart(dp(8));searchRow.addView(protocolChoice,typeParams);
        header.addView(searchRow,-1,-2);
        header.setPadding(0, 0, 0, dp(6));
        return header;
    }

    private void showSubscriptionsMenu(){
        PopupMenu p=new PopupMenu(this,load);
        p.getMenu().add(0,7,4,"Управление подписками");
        p.getMenu().add(0,1,1,"Вставить из буфера");
        p.getMenu().add(0,2,1,"Сканировать QR-код");
        p.getMenu().add(0,3,2,"Импорт из файла");
        p.getMenu().add(0,6,3,"Ввести ссылку вручную");
        p.getMenu().add(0,8,3,"Загрузить список прокси");
        p.getMenu().add(0,9,3,"Ручное добавление");
        p.setOnMenuItemClickListener(item->{switch(item.getItemId()){
            case 7:showSubscriptionManagement();break;
            case 1:importClipboard();break;
            case 2:scanImportQr();break;
            case 3:pickImportFile();break;
            case 6:if(importReady())showImport();break;
            case 8:if(importReady())showProxySourceImport();break;
            case 9:if(importReady())showManualNodePicker();break;
            default:return false;
        }return true;});p.show();
    }
    private void showManualNodePicker(){
        if(subscriptionChangeBlocked()||!importReady())return;
        new AlertDialog.Builder(this).setTitle("Ручное добавление").setItems(new String[]{"Прокси","Relay","DNS"},(d,i)->{if(i==0)showManualProxy(null);else if(i==1)showManualRelay();else showManualDns();}).setNegativeButton("Отмена",null).show();
    }
    private void showManualProxy(java.util.function.Consumer<Profile> selected){
        if(subscriptionChangeBlocked()||!importReady())return;
        LinearLayout panel=box(true);panel.setPadding(dp(16),dp(12),dp(16),dp(12));
        EditText name=relayPasteField(panel,"Название сервера","Необязательно","");
        String[] schemes={"socks","socks4","socks4a","http","https","ssh"};
        Spinner type=new Spinner(this);type.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,new String[]{"SOCKS5","SOCKS4","SOCKS4a","HTTP","HTTPS","SSH"}));
        formAdd(panel,routeNote("Тип прокси"),0,4);formAdd(panel,type,0,8);
        EditText host=relayPasteField(panel,"Сервер","Домен или IP","");
        EditText port=relayPasteField(panel,"Порт","1080","");port.setInputType(InputType.TYPE_CLASS_NUMBER);
        EditText user=relayPasteField(panel,"Логин","Необязательно","");
        EditText password=relayPasteField(panel,"Пароль","Необязательно","");((PasteField)password).maskSecret();
        EditText hostKey=relayPasteField(panel,"Публичный ключ SSH сервера","ssh-ed25519 AAAA…","");
        Runnable visibility=()->{int i=type.getSelectedItemPosition();setRelayFieldVisible(panel,password,i!=1&&i!=2);setRelayFieldVisible(panel,hostKey,i==5);};
        type.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener(){public void onItemSelected(AdapterView<?> p,View v,int i,long id){visibility.run();}public void onNothingSelected(AdapterView<?> p){}});visibility.run();
        styleForm(panel);ScrollView scroll=new ScrollView(this);scroll.addView(panel);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle(selected==null?"Добавить сервер":"Добавить прокси").setView(scroll).setNegativeButton("Отмена",null).setPositiveButton("Добавить",null).create();
        dialog.show();dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            if(subscriptionChangeBlocked()||!importReady())return;
            try{
                int index=type.getSelectedItemPosition(),number=Integer.parseInt(port.getText().toString().trim());
                String login=user.getText().toString(),pass=password.getText().toString();
                if((index==1||index==2))pass="";
                if(login.isEmpty()&&!pass.isEmpty())throw new IllegalArgumentException("Укажите логин");
                String credentials=login.isEmpty()?null:login+(index==1||index==2?"":":"+pass);
                String title=name.getText().toString().trim();
                java.net.URI uri=new java.net.URI(schemes[index],credentials,host.getText().toString().trim(),number,null,null,null);
                String raw=uri.toASCIIString();
                if(index==5){String key=hostKey.getText().toString().trim();if(login.isEmpty()||pass.isEmpty()||key.isEmpty()){importNotice("SSH: укажите логин, пароль и публичный ключ сервера");return;}raw+="?host_key="+java.net.URLEncoder.encode(key,"UTF-8");}
                if(!title.isEmpty())raw+="#"+new java.net.URI(null,null,title).getRawFragment();
                Profile p=Profile.parse(raw);
                if(NodeType.of(p)!=NodeType.PROXY||!ChainSettings.eligibleEntry(p))throw new IllegalArgumentException("Несовместимый прокси");
                Profile stored=app.addManualNode(p);
                if(selected==null)openSavedSubscription(SubscriptionSources.addedId(NodeType.PROXY),dialog);
                else{dialog.dismiss();selected.accept(stored);}
            }catch(Exception invalid){importNotice(invalid instanceof IllegalStateException?invalid.getMessage():"Проверьте сервер, порт и учётные данные прокси");}
        });
    }
    private void showProxySourceImport(){
        LinearLayout panel=box(true);panel.setPadding(dp(16),dp(12),dp(16),dp(12));
        EditText url=relayPasteField(panel,"Ссылка на список прокси","https://example.org/proxies.txt","");
        formAdd(panel,text("Тип адресов без схемы",14,INK,false),8,4);
        Spinner type=new Spinner(this);
        type.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,new String[]{"SOCKS5","SOCKS4","SOCKS4a","HTTP","HTTPS"}));
        formAdd(panel,type,0,8);styleForm(panel);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Загрузить список прокси").setView(panel).setNegativeButton("Отмена",null).setPositiveButton("Загрузить",null).create();
        dialog.show();dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            if(subscriptionChangeBlocked()||!importReady())return;
            String address=url.getText().toString().trim();
            try{
                if(!ServerImportPolicy.isUrl(address))throw new IllegalArgumentException("Укажите HTTPS-ссылку на список");
                Subscription.rememberProxyType(address,Subscription.PROXY_TYPES[type.getSelectedItemPosition()]);
                dialog.dismiss();importPayload(address,true);
            }catch(Exception invalid){importNotice("Некорректная HTTPS-ссылка или не удалось сохранить тип прокси");}
        });
    }
    private void spaceSubscriptionRows(AlertDialog dialog){
        android.widget.ListView list=dialog.getListView();
        if(list==null)return;
        list.setDivider(new android.graphics.drawable.ColorDrawable(android.graphics.Color.TRANSPARENT));
        list.setDividerHeight(dp(8));
    }
    private boolean subscriptionScanLocked(){
        return scanPending||scanAfterStop||app.checking||app.state==State.SCANNING||
            (app.state==State.STOPPING&&scanProgressBar!=null&&scanProgressBar.getVisibility()==View.VISIBLE);
    }
    private boolean subscriptionChangeBlocked(){
        if(app.savingSubscription){importNotice("Дождитесь сохранения подписки");return true;}
        if(!subscriptionScanLocked())return false;
        importNotice("Остановите проверку для смены или обновления подписки");
        return true;
    }
    private Button subscriptionIcon(String symbol,String label,int color,Runnable action){
        Button b=button("",color,0x00000000);b.setPadding(0,0,0,0);b.setMinWidth(0);b.setMinimumWidth(0);
        b.setContentDescription(label);b.setTooltipText(label);
        android.graphics.drawable.Drawable icon=new android.graphics.drawable.Drawable(){
            final android.graphics.Paint p=new android.graphics.Paint(3);
            @Override public void draw(android.graphics.Canvas c){
                c.save();c.translate(getBounds().left,getBounds().top);c.scale(getBounds().width()/24f,getBounds().height()/24f);
                p.setColor(color);p.setStrokeWidth(1.8f);p.setStrokeCap(android.graphics.Paint.Cap.ROUND);p.setStyle(android.graphics.Paint.Style.STROKE);
                if(symbol.equals("trash")){c.drawLine(4,6,20,6,p);c.drawLine(9,3,15,3,p);c.drawRoundRect(6,6,18,21,2,2,p);c.drawLine(10,10,10,17,p);c.drawLine(14,10,14,17,p);}
                else if(symbol.equals("save")){c.drawRoundRect(4,3,20,21,2,2,p);c.drawRect(8,3,16,10,p);c.drawRect(7,14,17,21,p);c.drawLine(13,5,13,8,p);}
                else if(symbol.equals("export")){c.drawLine(12,3,12,15,p);c.drawLine(7,8,12,3,p);c.drawLine(12,3,17,8,p);c.drawLine(4,14,4,21,p);c.drawLine(4,21,20,21,p);c.drawLine(20,21,20,14,p);}
                else if(symbol.equals("clear")){c.drawLine(4,5,20,5,p);c.drawLine(4,10,20,10,p);c.drawLine(4,15,12,15,p);c.drawLine(4,20,12,20,p);c.drawLine(15,14,21,20,p);c.drawLine(21,14,15,20,p);}
                else if(symbol.equals("gear")){c.drawCircle(12,12,5.5f,p);c.drawCircle(12,12,2.2f,p);for(int i=0;i<8;i++){double a=i*Math.PI/4;c.drawLine(12+(float)Math.cos(a)*6,12+(float)Math.sin(a)*6,12+(float)Math.cos(a)*9,12+(float)Math.sin(a)*9,p);}}
                else if(symbol.equals("clock")){c.drawCircle(12,12,9,p);c.drawLine(12,6,12,12,p);c.drawLine(12,12,16,14,p);}
                else if(symbol.equals("+")){c.drawLine(5,12,19,12,p);c.drawLine(12,5,12,19,p);}
                else if(symbol.equals("↻")){c.drawArc(4,4,20,20,-45,300,false,p);c.drawLine(20,3,20,9,p);c.drawLine(20,9,14,9,p);}
                else{c.drawCircle(12,12,9,p);c.drawLine(12,11,12,17,p);c.drawPoint(12,7,p);}
                c.restore();
            }
            @Override public void setAlpha(int a){p.setAlpha(a);}
            @Override public void setColorFilter(android.graphics.ColorFilter f){p.setColorFilter(f);}
            @Override public int getOpacity(){return android.graphics.PixelFormat.TRANSLUCENT;}
        };
        icon.setBounds(0,0,dp(18),dp(18));android.graphics.drawable.LayerDrawable centered=new android.graphics.drawable.LayerDrawable(new android.graphics.drawable.Drawable[]{icon});centered.setLayerSize(0,dp(18),dp(18));centered.setLayerGravity(0,Gravity.CENTER);b.setBackground(centered);b.setGravity(Gravity.CENTER);
        b.setOnClickListener(v->action.run());subscriptionToolbar.addView(b,dp(33),dp(42));return b;
    }
    private SubscriptionSources.Entry activeSubscription(){return sourceFilter.isEmpty()?null:SubscriptionSources.find(app.subscriptionSources(),sourceFilter);}
    private void confirmSubscriptionDelete(SubscriptionSources.Entry entry){
        if(SubscriptionSources.isSystem(entry.id)){importNotice("Системную подписку нельзя удалить");return;}
        if(subscriptionChangeBlocked())return;
        if(!canRefreshSource()){importNotice("Отключите VPN и завершите текущую операцию");return;}
        new AlertDialog.Builder(this).setTitle("Удалить подписку?").setMessage("Список серверов сохранится.")
            .setNegativeButton("Отмена",null).setPositiveButton("Удалить",(d,w)->{if(!subscriptionChangeBlocked()&&canRefreshSource())app.removeSubscriptionSource(entry.id);}).show();
    }
    private void confirmClearSubscription(){
        SubscriptionSources.Entry entry=activeSubscription();
        if(entry==null){importNotice("Сначала выберите подписку");return;}
        if(SubscriptionSources.isBuiltin(entry.id)){importNotice("Встроенную подписку нельзя очистить");return;}
        new AlertDialog.Builder(this).setTitle("Очистить подписку?").setMessage(entry.title+" · серверы в других подписках и общем пуле сохранятся.")
            .setNegativeButton("Отмена",null).setPositiveButton("Очистить",(d,w)->{
                if(subscriptionChangeBlocked())return;
                try{app.clearSubscription(entry.id);}catch(RuntimeException e){importNotice(e.getMessage());}
            }).show();
    }
    private void renameSubscription(SubscriptionSources.Entry entry){
        if(SubscriptionSources.isSystem(entry.id))return;
        EditText name=field("Название подписки");name.setText(entry.title);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Переименовать подписку").setView(name)
            .setNegativeButton("Отмена",null).setPositiveButton("Сохранить",null).create();
        dialog.setOnShowListener(v->dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(b->{
            if(subscriptionChangeBlocked())return;
            try{app.renameSubscription(entry.id,name.getText().toString());dialog.dismiss();showSubscriptionManagement();}
            catch(RuntimeException e){name.setError(e.getMessage());}
        }));dialog.show();
    }
    private void showSubscriptionManagement(){
        if(subscriptionChangeBlocked())return;
        try{
            List<SubscriptionSources.Entry> entries=app.subscriptionSources();
            LinearLayout content=box(true);content.setPadding(dp(16),dp(4),dp(16),dp(8));
            ScrollView scroll=new ScrollView(this);LinearLayout rows=box(true);scroll.addView(rows);
            content.addView(scroll,-1,Math.min(dp(360),dp(50)*Math.max(1,entries.size())));
            AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Управление подписками").setView(content).setNegativeButton("Закрыть",null).create();
            for(SubscriptionSources.Entry entry:entries){
                boolean selected=entry.id.equals(sourceFilter);
                Button row=button(entry.title+" · "+app.subscriptionCount(entry)+" · "+app.subscriptionType(entry.id).label,selected?palette.onAccent:INK,selected?MINT:PANEL);
                row.setGravity(Gravity.START|Gravity.CENTER_VERTICAL);
                LinearLayout line=box(false);line.setGravity(Gravity.CENTER_VERTICAL);
                LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,dp(46));lp.bottomMargin=dp(4);rows.addView(line,lp);
                line.addView(row,new LinearLayout.LayoutParams(0,-1,1f));
                row.setOnClickListener(v->{if(!subscriptionChangeBlocked()){dialog.dismiss();sourceActions(entry);}});
                Button properties=button("⚙",BLUE,PANEL);properties.setContentDescription("Свойства "+entry.title);
                line.addView(properties,dp(44),-1);
                properties.setOnClickListener(v->{if(!subscriptionChangeBlocked()){dialog.dismiss();sourceActions(entry);}});
                if(SubscriptionSources.isSystem(entry.id)){line.addView(new View(this),dp(44),-1);continue;}
                Button drag=button("☰",INK,PANEL);drag.setContentDescription("Перетащить "+entry.title);line.addView(drag,dp(44),-1);
                drag.setOnLongClickListener(v->v.startDragAndDrop(android.content.ClipData.newPlainText("subscription",entry.id),new View.DragShadowBuilder(line),entry.id,0));
                line.setOnDragListener((v,event)->{
                    if(!(event.getLocalState() instanceof String))return false;
                    switch(event.getAction()){
                        case android.view.DragEvent.ACTION_DRAG_STARTED:return true;
                        case android.view.DragEvent.ACTION_DRAG_ENTERED:line.setAlpha(.55f);return true;
                        case android.view.DragEvent.ACTION_DRAG_EXITED:case android.view.DragEvent.ACTION_DRAG_ENDED:line.setAlpha(1f);return true;
                        case android.view.DragEvent.ACTION_DROP:
                            line.setAlpha(1f);if(subscriptionChangeBlocked())return false;
                            try{app.reorderSubscription((String)event.getLocalState(),entry.id);dialog.dismiss();showSubscriptionManagement();return true;}
                            catch(RuntimeException e){importNotice(e.getMessage());return false;}
                        default:return true;
                    }
                });
            }
            Button manual=button("Ручное добавление",MINT,PANEL);content.addView(manual,-1,-2);
            manual.setOnClickListener(v->{dialog.dismiss();showManualNodePicker();});
            Button add=button("+ Добавить",MINT,PANEL);content.addView(add,-1,-2);
            add.setOnClickListener(v->{if(!subscriptionChangeBlocked()){dialog.dismiss();showAddSubscription();}});
            dialog.show();
        }catch(RuntimeException e){importNotice("Не удалось открыть управление подписками");}
    }
    private String appTransportName(String mode){
        int i=java.util.Arrays.asList(SettingsRepository.AUTO_SUBSCRIPTION_MODES).indexOf(mode);
        return i<0?mode:SettingsRepository.AUTO_SUBSCRIPTION_LABELS[i];
    }
    private CheckBox transportOption(LinearLayout panel,String label,boolean checked){
        CheckBox value=new CheckBox(this);value.setText(label);value.setChecked(checked);panel.addView(value,-1,-2);return value;
    }
    private void showSubscriptionResolver(){showSubscriptionResolver(new SettingsRepository(this));}
    private void showSubscriptionResolver(SettingsRepository settings){
        if(!profileEditAllowed())return;
        LinearLayout panel=box(true);panel.setPadding(dp(16),dp(8),dp(16),dp(8));
        EditText value=dpiField(panel,"DoH для ECH и CDN DNS","https://1.1.1.1/dns-query",settings.subscriptionFallbackDoh());
        styleForm(panel);
        AlertDialog d=new AlertDialog.Builder(this).setTitle("DNS подписок").setView(panel).setNegativeButton("Отмена",null).setPositiveButton("Сохранить",null).create();
        d.show();d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            if(subscriptionChangeBlocked()||app.importing)return;
            try{settings.saveSubscriptionEchDoh(value.getText().toString());d.dismiss();refreshModeSettings();}
            catch(RuntimeException invalid){value.setError(invalid.getMessage());}
        });
    }
    private String subscriptionTransportLabel(SettingsRepository settings){
        switch(settings.subscriptionMode()){
            case RelaySettings.DNSTT:return "HTTPS-транспорт: DNSTT + SSH ▾";
            case RelaySettings.DNS:return "HTTPS-транспорт: DNS-туннель ▾";
            case RelaySettings.API:return "HTTPS-транспорт: HTTPS API relay ▾";
            case RelaySettings.ICMP:return "HTTPS-транспорт: ICMP relay ▾";
            case RelaySettings.MASQUE:return "HTTPS-транспорт: MASQUE ▾";
            case RelaySettings.TURN:return "HTTPS-транспорт: TURN ▾";
            case RelaySettings.WEBRTC:return "HTTPS-транспорт: WebRTC ▾";
            case RelaySettings.S3:case RelaySettings.YANDEX:case RelaySettings.VK:case RelaySettings.SELECTEL:return "HTTPS-транспорт: "+RelaySettings.label(settings.subscriptionMode())+" ▾";
            case "byedpi":return "HTTPS-транспорт: HTTPS + ByeDPI ▾";
            case "ech_byedpi":return "HTTPS-транспорт: CDN + ECH + ByeDPI ▾";
            case "http3":return "HTTPS-транспорт: HTTP/3 ▾";
            case "http3_ech":return "HTTPS-транспорт: HTTP/3 + ECH ▾";
            case "auto_transport":return "HTTPS-транспорт: Авто ("+settings.subscriptionAutoModes().size()+") ▾";
            case "auto_ech":return "HTTPS-транспорт: Авто (строгий ECH) ▾";
            case "ech_fragment":return "HTTPS-транспорт: ECH + TLS Fragment ▾";
            case "fronting_byedpi":return "HTTPS-транспорт: Domain Fronting + ByeDPI ▾";
            case "fronting":return "HTTPS-транспорт: Domain Fronting ▾";
            case "ech":return "HTTPS-транспорт: CDN + ECH ▾";
            default:return "HTTPS-транспорт: HTTPS ▾";
        }
    }
    private void showAddSubscription(){showLocalSubscriptionDialog(false);}
    private void showSaveSubscriptionAs(){showLocalSubscriptionDialog(true);}
    private void showLocalSubscriptionDialog(boolean saveAs){
        if(subscriptionChangeBlocked())return;
        if(!canRefreshSource()||readingImportFile){
            importNotice("Отключите VPN и завершите текущую операцию");return;
        }
        LinearLayout form=box(true);form.setPadding(dp(20),dp(4),dp(20),dp(8));
        EditText name=field("Название подписки");form.addView(name,-1,-2);
        Spinner typePicker=new Spinner(this);
        typePicker.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,Arrays.stream(NodeType.SUBSCRIPTION_TYPES).map(t->t.label).toArray(String[]::new)));
        typePicker.setSelection(Math.max(0,Arrays.asList(NodeType.SUBSCRIPTION_TYPES).indexOf(app.subscriptionType(sourceFilter))));
        if(!saveAs){formAdd(form,text("Тип подписки",14,INK,false),8,4);formAdd(form,typePicker,0,8);}
        ProgressBar savingBar=new ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);
        savingBar.setIndeterminate(true);savingBar.setIndeterminateTintList(ColorStateList.valueOf(MINT));
        savingBar.setContentDescription("Сохранение подписки");
        savingBar.setVisibility(View.GONE);
        if(saveAs){LinearLayout.LayoutParams barParams=new LinearLayout.LayoutParams(-1,dp(4));barParams.topMargin=dp(12);form.addView(savingBar,barParams);}
        final String copySource=sourceFilter;
        styleForm(form);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle(saveAs?"Сохранить как…":"Добавить подписку").setView(form)
            .setNegativeButton("Отмена",null).setPositiveButton(saveAs?"Сохранить":"Добавить",null).create();
        dialog.setOnShowListener(v->dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(w->{
            if(subscriptionChangeBlocked()||!canRefreshSource()||readingImportFile)return;
            try{
                if(saveAs){
                    name.setError(null);
                    name.setEnabled(false);dialog.setCancelable(false);dialog.setCanceledOnTouchOutside(false);
                    dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(false);
                    dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setEnabled(false);
                    savingBar.setVisibility(View.VISIBLE);
                    try{
                        app.saveSubscriptionAs(name.getText().toString(),copySource,(id,error)->{
                            if(isFinishing()||isDestroyed())return;
                            if(id!=null){openSavedSubscription(id,dialog);return;}
                            savingBar.setVisibility(View.GONE);name.setEnabled(true);
                            dialog.setCancelable(true);dialog.setCanceledOnTouchOutside(true);
                            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(true);
                            dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setEnabled(true);
                            name.setError(error);
                        });
                    }catch(IllegalArgumentException|IllegalStateException e){
                        savingBar.setVisibility(View.GONE);name.setEnabled(true);
                        dialog.setCancelable(true);dialog.setCanceledOnTouchOutside(true);
                        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(true);
                        dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setEnabled(true);
                        name.setError(e.getMessage());
                    }
                }else openSavedSubscription(app.createLocalSubscription(name.getText().toString(),NodeType.SUBSCRIPTION_TYPES[typePicker.getSelectedItemPosition()]),dialog);
            }catch(IllegalArgumentException|IllegalStateException e){name.setError(e.getMessage());}
        }));
        dialog.show();
    }
    private void openSavedSubscription(String id,AlertDialog dialog){
        clearExportSelection();resetImportFilters();sourceFilter=id;
        getPreferences(MODE_PRIVATE).edit().putString("selectedSubscription",id).putString("subscriptionPickerType",app.subscriptionType(id).name()).apply();
        renderSources();if(displayed!=null){adapter.rebuild();renderCategories();}
        dialog.dismiss();showScreen(1);
    }
    private void showSubscriptionPicker(){
        if(subscriptionChangeBlocked())return;
        try{
            List<SubscriptionSources.Entry> entries=app.subscriptionSources();
            LinearLayout content=box(true);content.setPadding(dp(16),dp(4),dp(16),dp(8));
            ScrollView scroll=new ScrollView(this);LinearLayout rows=box(true);scroll.addView(rows);
            LinearLayout header=box(false);header.setGravity(Gravity.CENTER_VERTICAL);header.addView(text("Подписки",18,INK,true),new LinearLayout.LayoutParams(0,-2,1));
            Spinner kind=new Spinner(this);kind.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,new String[]{"VPN","Relays","DNS"}));header.addView(kind,new LinearLayout.LayoutParams(-2,-2));content.addView(header);
            content.addView(scroll,-1,dp(360));
            AlertDialog picker=new AlertDialog.Builder(this).setView(content).setNegativeButton("Закрыть",null).create();
            Runnable refresh=()->{rows.removeAllViews();NodeType type=NodeType.SUBSCRIPTION_TYPES[kind.getSelectedItemPosition()];
            for(int i=0;i<entries.size()+NodeType.SUBSCRIPTION_TYPES.length;i++){
                final NodeType aggregate=i<NodeType.SUBSCRIPTION_TYPES.length?NodeType.SUBSCRIPTION_TYPES[i]:null;
                final SubscriptionSources.Entry entry=aggregate!=null?null:entries.get(i-NodeType.SUBSCRIPTION_TYPES.length);
                if(entry==null?aggregate!=type:entry.type!=type)continue;
                String id=entry==null?aggregate.viewId:entry.id;boolean selected=id.equals(sourceFilter);
                Button row=button((entry==null?aggregate.allLabel+" · "+app.subscriptionMembers(id).size():entry.title+" · "+app.subscriptionCount(entry)+" · "+app.subscriptionType(id).label),selected?palette.onAccent:INK,selected?MINT:PANEL);
                row.setGravity(Gravity.START|Gravity.CENTER_VERTICAL);
                LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,dp(46));lp.bottomMargin=dp(4);rows.addView(row,lp);
                if(entry!=null){row.setContentDescription(row.getText()+", удерживайте для сведений");row.setOnLongClickListener(v->{if(!subscriptionChangeBlocked()){picker.dismiss();sourceActions(entry);}return true;});}
                row.setOnClickListener(v->{
                    if(subscriptionChangeBlocked())return;
                    clearExportSelection();resetImportFilters();sourceFilter=id;serverPage=0;categoryFilter="";categoriesFrom=null;categorySignature="";
                    getPreferences(MODE_PRIVATE).edit().putString("selectedSubscription",sourceFilter).apply();
                    renderSources();if(displayed!=null){adapter.rebuild();renderCategories();}
                    picker.dismiss();showScreen(1);
                });
            }
            };
            int remembered=0;
            String savedKind=getPreferences(MODE_PRIVATE).getString("subscriptionPickerType",NodeType.VPN.name());
            for(int i=0;i<NodeType.SUBSCRIPTION_TYPES.length;i++)if(NodeType.SUBSCRIPTION_TYPES[i].name().equals(savedKind))remembered=i;
            kind.setSelection(remembered);
            kind.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener(){public void onItemSelected(android.widget.AdapterView<?> p,View v,int pos,long id){getPreferences(MODE_PRIVATE).edit().putString("subscriptionPickerType",NodeType.SUBSCRIPTION_TYPES[pos].name()).apply();refresh.run();}public void onNothingSelected(android.widget.AdapterView<?> p){}});
            refresh.run();picker.show();
        }catch(RuntimeException e){importNotice("Не удалось открыть список подписок");}
    }
    private boolean importReady(){
        if(canChoose()&&!app.speedChecking&&!readingImportFile)return true;
        importNotice("Завершите текущую операцию");return false;
    }
    private void resetImportFilters(){
        sourceFilter="";serverPage=0;categoryFilter="";protocolFilter="";securityFilter="";transportFilter="";flowFilter="";byeDpiFilter="";categoriesFrom=null;categorySignature="";
        getPreferences(MODE_PRIVATE).edit().remove("selectedSubscription").apply();
        if(filter!=null)filter.setText("");
    }
    private void importPayload(String value){importPayload(value,false);}
    private void importPayload(String value,boolean classified){importPayload(value,classified,false);}
    private void importPayload(String value,boolean classified,boolean manual){
        if(subscriptionChangeBlocked()||!importReady())return;
        try{value=ServerImportPolicy.checked(value);}catch(Exception e){importNotice("Пустые, слишком большие или некорректные данные");return;}
        if(!classified&&Subscription.bareProxyList(value)&&!value.toLowerCase(java.util.Locale.ROOT).contains("#proxy-type:")){
            final String payload=value;
            new AlertDialog.Builder(this).setTitle("Тип прокси")
                .setItems(new String[]{"SOCKS5","SOCKS4","SOCKS4a","HTTP","HTTPS"},(d,i)->importPayload("#proxy-type: "+Subscription.PROXY_TYPES[i]+"\n"+payload,true,manual))
                .setNegativeButton("Отмена",null).show();return;
        }
        if(!classified&&ServerImportPolicy.ambiguousHttpsProxy(value)){
            final String payload=value;
            new AlertDialog.Builder(this).setTitle("Тип HTTPS-ссылки")
                .setItems(new String[]{"Подписка","HTTPS-прокси"},(d,i)->importPayload(i==0?payload:"#proxy-type: https\n"+payload,true,manual))
                .setNegativeButton("Отмена",null).show();return;
        }
        if(ServerImportPolicy.isUrl(value))try{Subscription.validateUrl(value);}catch(Exception bad){importNotice("Некорректная HTTPS-ссылка подписки");return;}
        showScreen(1);
        app.importIntoSubscription(value,sourceFilter,new IglaApp.ImportResultListener(){
            @Override public void onImported(String selectedId){
                if(isFinishing()||isDestroyed())return;
                clearExportSelection();
                resetImportFilters();sourceFilter=selectedId;
                getPreferences(MODE_PRIVATE).edit().putString("selectedSubscription",selectedId).apply();
                renderSources();if(displayed!=null){adapter.rebuild();renderCategories();}
                showScreen(1);
            }
            @Override public void onUnnamed(Subscription.Result result){
                if(isFinishing()||isDestroyed())return;
                if(manual&&result.sourceUrl==null){
                    try{
                        NodeType type=NodeType.homogeneous(result.profiles);
                        if(type==NodeType.VPN||type==NodeType.RELAY||type==NodeType.DNS){app.completeUnnamedImport(result,SubscriptionSources.addedId(type),null,this);return;}
                    }catch(RuntimeException invalid){importNotice(invalid.getMessage());return;}
                }
                showUnnamedImportChoice(result,sourceFilter,this);
            }
            @Override public void onExisting(SubscriptionSources.Entry entry){
                if(isFinishing()||isDestroyed()||subscriptionChangeBlocked())return;
                if(!entry.hasSource()){
                    importNotice("Подписка с таким названием уже существует, но у неё нет источника");return;
                }
                new AlertDialog.Builder(MainActivity.this).setTitle(entry.title)
                    .setMessage("Подписка уже существует. Обновить подписку из сохранённого источника?")
                    .setNegativeButton("Отмена",null).setPositiveButton("Обновить",(d,w)->{
                        if(subscriptionChangeBlocked())return;
                        if(!canDownloadSubscription()){
                            importNotice("Завершите текущие операции");return;
                        }
                        showScreen(1);app.refreshSubscription(entry.id);
                    }).show();
            }
        });
    }
    private void showUnnamedImportChoice(Subscription.Result result,String currentId,IglaApp.ImportResultListener listener){
        final NodeType type;
        try{type=NodeType.homogeneous(result.profiles);}catch(IllegalArgumentException invalid){importNotice(invalid.getMessage());return;}
        List<SubscriptionSources.Entry> targets=new ArrayList<>();
        for(SubscriptionSources.Entry entry:app.subscriptionSources())
            if(entry.type==type)targets.add(entry);
        targets.sort((a,b)->{int system=Boolean.compare(SubscriptionSources.isSystem(b.id),SubscriptionSources.isSystem(a.id));return system!=0?system:Boolean.compare(b.id.equals(currentId),a.id.equals(currentId));});
        List<String> labels=new ArrayList<>();for(SubscriptionSources.Entry e:targets)labels.add(e.title);
        labels.add("Создать новую подписку");
        new AlertDialog.Builder(this).setTitle("Выберите подписку · "+type.label)
            .setItems(labels.toArray(new String[0]),(d,i)->{
                if(i==targets.size()){showUnnamedImportName(result,listener);return;}
                try{if(!subscriptionChangeBlocked()&&importReady())app.completeUnnamedImport(result,targets.get(i).id,null,listener);}
                catch(IllegalArgumentException|IllegalStateException invalid){importNotice(invalid.getMessage());}
            }).setNegativeButton("Отмена",null).show();
    }
    private void showUnnamedImportName(Subscription.Result result,IglaApp.ImportResultListener listener){
        LinearLayout form=box(true);form.setPadding(dp(20),dp(4),dp(20),dp(8));
        EditText name=field("Название подписки");form.addView(name,-1,-2);
        styleForm(form);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Новая подписка").setView(form)
            .setNegativeButton("Отмена",(d,w)->importNotice("Импорт отменён"))
            .setOnCancelListener(d->importNotice("Импорт отменён")).setPositiveButton("Создать",null).create();
        dialog.setOnShowListener(v->dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(w->{
            if(subscriptionChangeBlocked()||!importReady())return;
            try{
                app.completeUnnamedImport(result,"",name.getText().toString(),listener);
                dialog.dismiss();
            }catch(IllegalArgumentException|IllegalStateException e){name.setError(e.getMessage());}
        }));
        dialog.show();
    }
    private void scanImportQr(){
        if(!importReady())return;
        try{new com.google.zxing.integration.android.IntentIntegrator(this)
            .setRequestCode(IMPORT_QR).setDesiredBarcodeFormats(com.google.zxing.integration.android.IntentIntegrator.QR_CODE)
            .setPrompt("Наведите камеру на QR-код подписки или сервера").setBeepEnabled(false).setOrientationLocked(false).initiateScan();}
        catch(RuntimeException e){importNotice("Камера недоступна");}
    }
    private void pickImportFile(){
        if(!importReady())return;
        try{startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"),IMPORT_FILE);}
        catch(RuntimeException e){importNotice("Не удалось открыть выбор файла");}
    }
    private void readImportFile(android.net.Uri uri){
        if(!importReady())return;
        if(!"content".equals(uri.getScheme())){importNotice("Выберите файл через системный диалог");return;}
        readingImportFile=true;showScreen(1);render();
        new Thread(()->{
            String value=null;try(java.io.InputStream in=getContentResolver().openInputStream(uri)){if(in!=null)value=ServerImportPolicy.read(in);}catch(Exception ignored){}
            final String payload=value;
            runOnUiThread(()->{readingImportFile=false;if(isFinishing()||isDestroyed())return;if(payload==null){render();importNotice("Не удалось прочитать текстовый файл (UTF-8, до 2 МиБ)");}else importPayload(payload);});
        },"igla-import-file").start();
    }
    private boolean canPowerConnect(){
        ConnectionMode mode=ConnectionMode.read(this);
        if(mode.localRouted())return BuildConfig.SINGLE_APK_TUN&&(ConnectionMode.noVpnEnabled(this)?app.engines.noVpnAvailable(app.engines.noVpnMode())&&(mode==ConnectionMode.DIRECT||ByeDpiScanner.available(this)):(app.engines.available(EngineManager.SING)||app.engines.available(EngineManager.XRAY)));
        return app.profiles.stream().anyMatch(NodeType::vpn)||(mode==ConnectionMode.ONLY
            &&ByeDpiUdpPolicy.read(ByeDpiCatalog.prefs(this))!=ByeDpiUdpPolicy.VPN);
    }
    private boolean serverListAvailable(){
        if(ConnectionMode.noVpnEnabled(this))return false;
        ConnectionMode mode=ConnectionMode.read(this);
        return mode.vpnEnabled()||app.state==State.IDLE||mode==ConnectionMode.ONLY&&ByeDpiUdpPolicy.read(ByeDpiCatalog.prefs(this))==ByeDpiUdpPolicy.VPN;
    }
    private void validateRequestedMode(ConnectionMode mode,boolean whitelist){
        if(mode!=ConnectionMode.VPN&&!BuildConfig.SINGLE_APK_TUN)
            throw new IllegalArgumentException("Этот режим отсутствует в сборке");
        if(mode.byeDpiEnabled()&&!ByeDpiScanner.available(this)&&mode!=ConnectionMode.HYBRID)
            throw new IllegalArgumentException("ByeDPI отсутствует в сборке");
        if(mode.localRouted()&&!ConnectionMode.routingLocked(this)&&!ConnectionMode.noVpnEnabled(this)&&!ConnectionMode.globalRouting(this))
            throw new IllegalArgumentException("Для локального режима выберите пользовательский или страновой пресет");
        SettingsRepository repo=new SettingsRepository(this,whitelist?SettingsRepository.Scope.WHITELIST:mode==ConnectionMode.ONLY?SettingsRepository.Scope.BYEDPI:SettingsRepository.Scope.VPN);
        repo.dns().validate(repo.routing());(mode==ConnectionMode.ONLY?repo.connectionForPureByeDpi():repo.connection()).validateDns(repo.dns());
        if(modeReconnectPending()){
            if(mode.vpnEnabled()&&app.profiles.isEmpty())throw new IllegalArgumentException("Сначала добавьте VPN-сервер или отключите текущий сеанс");
            if(mode==ConnectionMode.ONLY&&ByeDpiUdpPolicy.read(ByeDpiCatalog.prefs(this))==ByeDpiUdpPolicy.VPN
                &&(app.selected<0||app.selected>=app.profiles.size()||!ByeDpiUdpPolicy.supports(app.profiles.get(app.selected))))
                throw new IllegalArgumentException("Выберите совместимый сервер для UDP");
        }
    }
    private void showWhitelistExit(){
        if(!canChangeMode()){importNotice("Завершите текущие операции");return;}
        boolean current=ConnectionMode.whitelistLocal(this);
        new AlertDialog.Builder(this).setTitle("Белые списки · выход")
            .setSingleChoiceItems(new String[]{"Через VPN-сервер","Локально · без VPN-сервера"},current?1:0,(d,i)->{
                d.dismiss();if(!canChangeMode()||current==(i==1))return;
                try{
                    boolean active=ConnectionMode.whitelistEnabled(this),local=i==1;
                    ConnectionMode target=ConnectionMode.whitelistRoute(this,local);
                    if(local&&!ConnectionMode.routingLocked(this))throw new IllegalArgumentException("Выберите пользовательский или страновой пресет в маршрутизации");
                    if(active){
                        validateRequestedMode(target,true);ConnectionMode.saveWhitelist(this,true,local);
                        if(modeReconnectPending())reconnectMode();
                    }else ConnectionMode.saveWhitelistExit(this,local);
                    refreshModeSettings();render();
                }catch(RuntimeException failure){importNotice(failure.getMessage());}
            }).setNegativeButton("Отмена",null).show();
    }
    private boolean canChangeMode(){
        return !app.systemAlwaysOn&&!app.systemLockdown&&!app.importing&&!app.checking
            &&!GatewaySharingService.blocksVpn(this)&&(app.state==State.IDLE||modeReconnectPending());
    }
    private boolean modeReconnectPending(){
        return app.state==State.ACTIVE||app.state==State.STARTING||app.state==State.SWITCHING
            ||(app.state==State.STOPPING&&(app.modeRestartPending||app.pendingHandoffTarget!=null));
    }
    private void reconnectMode(){
        if(app.state==State.STOPPING){app.refresh();return;}
        try{startService(new Intent(this,TunnelService.class).setAction(TunnelService.RECONNECT_MODE));}
        catch(RuntimeException failure){failSwitchDispatch("Не удалось переподключить VPN");}
    }
    private void chooseByeDpiPreset(String pref,Runnable changed){
        android.content.SharedPreferences prefs=ByeDpiCatalog.prefs(this);
        List<ByeDpiPresets.Entry> entries;
        try{entries=ByeDpiPresets.entries(prefs);}
        catch(IllegalArgumentException invalid){
            importNotice("Каталог пресетов: "+invalid.getMessage());return;
        }
        ByeDpiPresets.migrateProfiles(prefs);
        String current=prefs.getString(pref,"");
        ListView list=new ListView(this);
        list.setDivider(null);list.setDividerHeight(0);list.setPadding(dp(12),dp(4),dp(12),dp(4));
        list.setClipToPadding(false);
        BaseAdapter rows=new BaseAdapter(){
            public int getCount(){return entries.size()+1;}
            public Object getItem(int i){return i==0?null:entries.get(i-1);}
            public long getItemId(int i){return i;}
            @Override public boolean areAllItemsEnabled(){return false;}
            @Override public boolean isEnabled(int i){return i==0||entries.get(i-1).strategy!=null;}
            public View getView(int i,View convert,ViewGroup parent){
                ByeDpiPresets.Entry entry=i==0?null:entries.get(i-1);
                boolean checked=entry==null?current.isEmpty():entry.key().equals(current);
                LinearLayout outer=box(true),card=box(true);
                outer.setPadding(0,dp(4),0,dp(4));
                card.setPadding(dp(12),dp(12),dp(12),dp(12));
                card.setBackground(shape(checked?SELECTED:PANEL,14,checked?MINT:EDGE));
                card.addView(text((checked?"✓  ":"")+(entry==null?"Авто":entry.name),15,INK,true));
                if(entry!=null){
                    TextView args=text(entry.raw.isEmpty()?"Без модификации пакетов":entry.raw,12,MUTED,false);
                    args.setSingleLine(false);args.setTypeface(android.graphics.Typeface.MONOSPACE);
                    args.setPadding(0,dp(5),0,0);card.addView(args,-1,-2);
                    if(!entry.reason.isEmpty()){
                        TextView reason=text(entry.reason,12,PEACH,false);reason.setSingleLine(false);
                        reason.setPadding(0,dp(5),0,0);card.addView(reason,-1,-2);
                    }
                }
                outer.addView(card,-1,-2);return outer;
            }
        };
        list.setAdapter(rows);
        // Keep the actions outside the scrolling list and always in one row.
        LinearLayout content=box(true);
        content.addView(list,new LinearLayout.LayoutParams(-1,0,1));
        LinearLayout actions=box(false);
        actions.setPadding(dp(12),dp(4),dp(12),dp(8));
        Button refresh=button("Обновить",MINT,PANEL);
        Button cancel=button("Отмена",INK,PANEL);
        LinearLayout.LayoutParams refreshParams=new LinearLayout.LayoutParams(0,dp(48),1);
        refreshParams.rightMargin=dp(8);
        actions.addView(refresh,refreshParams);
        actions.addView(cancel,new LinearLayout.LayoutParams(0,dp(48),1));
        content.addView(actions,-1,-2);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Пресет ByeDPI")
            .setView(content).create();
        cancel.setOnClickListener(v->dialog.dismiss());
        refresh.setOnClickListener(v->{
            dialog.dismiss();
            ByeDpiCatalog.refreshExternal(this,result->{
                if(isDestroyed()||isFinishing())return;
                importNotice(result);
                chooseByeDpiPreset(pref,changed);
            });
        });
        list.setOnItemClickListener((parent,v,i,id)->{
            if(!canChangeMode()||!rows.isEnabled(i))return;
            String value=i==0?"":entries.get(i-1).key();
            if(!prefs.edit().putString(pref,value).commit()){
                importNotice("Не удалось сохранить пресет ByeDPI");return;
            }
            dialog.dismiss();changed.run();
        });
        dialog.show();
        android.graphics.Rect visible=new android.graphics.Rect();
        getWindow().getDecorView().getWindowVisibleDisplayFrame(visible);
        android.view.Window window=dialog.getWindow();
        if(window!=null){
            int width=Math.min(dp(560),Math.max(dp(160),visible.width()-dp(24)));
            int height=Math.min(dp(620),Math.max(dp(120),visible.height()-dp(24)));
            window.setLayout(width,height);
        }
        for(int i=0;i<entries.size();i++)if(entries.get(i).key().equals(current)){list.setSelection(i+1);break;}
    }
    private void updateVpnByeDpiSwitch(){
        if(vpnByeDpiSwitch==null)return;
        vpnByeDpiSwitch.setChecked(ConnectionMode.vpnByeDpiEnabled(this));
        vpnByeDpiSwitch.setEnabled(canChangeMode()&&BuildConfig.SINGLE_APK_TUN&&ByeDpiScanner.available(this)
            &&ConnectionMode.globalRouting(this)&&!ConnectionMode.whitelistEnabled(this)
            &&("off".equals(RelaySettings.vpnMode(this))||ConnectionMode.vpnByeDpiEnabled(this)));
    }
    private void changeVpnByeDpi(boolean enabled){
        if(!canChangeMode()||!BuildConfig.SINGLE_APK_TUN||!ByeDpiScanner.available(this)
                ||!ConnectionMode.globalRouting(this)||ConnectionMode.whitelistEnabled(this)){
            updateVpnByeDpiSwitch();return;
        }
        try{
            boolean standalone=ConnectionMode.explicitByeDpiEnabled(this);
            if(enabled&&!"off".equals(RelaySettings.vpnMode(this)))throw new IllegalArgumentException("Сначала отключите входной relay VPN");
            if(!standalone)validateRequestedMode(enabled?ConnectionMode.COMBINED:ConnectionMode.VPN,false);
            ConnectionMode.saveVpnByeDpi(this,enabled);
            if(!standalone&&modeReconnectPending())reconnectMode();
            refreshModeSettings();
        }catch(RuntimeException failure){importNotice(failure.getMessage());}
        render();
    }
    private boolean canChooseEngine(){
        return !app.awgMode&&canChangeMode();
    }

    private void showEngineChoice(){showEngineChoice(ConnectionMode.noVpnEnabled(this));}
    private void showEngineChoice(boolean local){
        if(!canChooseEngine())return;
        java.util.List<String> modes=new java.util.ArrayList<>();
        for(String mode:local?new String[]{EngineManager.AUTO,EngineManager.HEV,EngineManager.XRAY,EngineManager.SING}:new String[]{EngineManager.AUTO,EngineManager.XRAY,EngineManager.SING})
            if(local?app.engines.noVpnAvailable(mode):app.engines.available(mode))modes.add(mode);
        String[] labels=modes.stream().map(EngineManager::label).toArray(String[]::new);
        new AlertDialog.Builder(this).setTitle(local?"Движок noVPN":"Ядро VPN").setSingleChoiceItems(labels,Math.max(0,modes.indexOf(local?app.engines.noVpnMode():app.engines.mode())),(d,i)->{
            if(!canChooseEngine()){d.dismiss();return;}
            String mode=modes.get(i);
            if(mode.equals(local?app.engines.noVpnMode():app.engines.mode())){d.dismiss();return;}
            if(local){
                app.engines.noVpnMode(mode);d.dismiss();
                presetSaved(ConnectionMode.noVpnEnabled(this));return;
            }
            try{
                if(BuildConfig.SINGLE_APK_TUN){SettingsRepository repo=new SettingsRepository(this,SettingsRepository.Scope.VPN);ConnectionSettings c=repo.connection();DnsSettings n=repo.dns();RoutingSettings route=repo.routing();
                    if(EngineManager.SING.equals(mode)&&!route.supports(false))throw new IllegalArgumentException("Текущие настройки требуют Xray или Авто");
                    if(EngineManager.XRAY.equals(mode)&&(!n.supports(true)||!route.supports(true)))throw new IllegalArgumentException("Текущие настройки требуют sing-box или Авто");
                }
                d.dismiss();
                app.engines.mode(mode);
                presetSaved(!ConnectionMode.noVpnEnabled(this));
            }catch(RuntimeException invalid){importNotice("Ядро несовместимо с текущими настройками");}
        }).setNegativeButton("Отмена",null).show();
    }
    private void sourceActions(SubscriptionSources.Entry entry){
        if(subscriptionChangeBlocked())return;
        ScrollView body=new ScrollView(this);body.setFillViewport(false);
        LinearLayout wrap=box(true);wrap.setPadding(dp(16),dp(8),dp(16),dp(12));body.addView(wrap);
        LinearLayout info=routeCard(wrap);
        LinearLayout infoHeader=box(false);infoHeader.setGravity(Gravity.CENTER_VERTICAL);
        infoHeader.addView(text("Информация",16,INK,true),new LinearLayout.LayoutParams(0,-2,1));
        Button rename=button("✎",BLUE,PANEL);rename.setContentDescription("Переименовать");rename.setTooltipText("Переименовать");
        if(!SubscriptionSources.isSystem(entry.id))infoHeader.addView(rename,dp(44),dp(44));
        info.addView(infoHeader,-1,-2);
        info.addView(text("Серверов: "+app.subscriptionCount(entry),14,INK,false));
        java.text.DateFormat date=java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT,java.text.DateFormat.SHORT);
        info.addView(routeNote("Последнее обновление: "+(entry.updatedAt>0?date.format(new java.util.Date(entry.updatedAt)):"не было")));
        if(entry.type==NodeType.VPN){
            List<Profile> members=app.subscriptionProfiles(entry.id);
            int tested=0,httpsOk=0,httpsFailed=0,speedCount=0;long last=0;double speedSum=0;
            for(Profile profile:members){
                SavedServerTests saved=app.savedTests(profile);
                Long ms=saved.httpsMs();Double mbps=saved.mbps();
                if(saved.latestAt()>0||app.tcpLatency(profile)>=0)tested++;
                if(ms!=null){if(ms>=0)httpsOk++;else httpsFailed++;}
                if(mbps!=null&&mbps>0){speedCount++;speedSum+=mbps;}
                last=Math.max(last,saved.latestAt());
            }
            info.addView(routeNote("Результаты тестов: "+tested+" из "+members.size()));
            info.addView(routeNote("HTTPS: успешно "+httpsOk+" · без ответа "+httpsFailed));
            if(speedCount>0)info.addView(routeNote("Средняя скорость: "+TunTraffic.speedLabel(speedSum/speedCount)+" · измерено "+speedCount));
            if(last>0)info.addView(routeNote("Последний тест: "+date.format(new java.util.Date(last))));
        }

        if(!entry.hasSource())info.addView(routeNote("Локальная подписка · без источника"));
        else try{
            String url=SubscriptionVault.open(entry.id,entry.cipher);
            info.addView(routeNote("Источник"));
            LinearLayout sourceRow=box(false);sourceRow.setGravity(Gravity.CENTER_VERTICAL);
            TextView link=text(url,13,BLUE,false);link.setSingleLine(false);link.setMaxLines(3);link.setEllipsize(TextUtils.TruncateAt.END);
            sourceRow.addView(link,new LinearLayout.LayoutParams(0,-2,1f));
            Button copy=button("",MINT,PANEL);copy.setPadding(0,0,0,0);copy.setMinWidth(0);copy.setMinimumWidth(0);
            copy.setContentDescription("Копировать ссылку");copy.setTooltipText("Копировать ссылку");
            android.graphics.drawable.Drawable copyIcon=new android.graphics.drawable.Drawable(){
                final android.graphics.Paint p=new android.graphics.Paint(3);
                @Override public void draw(android.graphics.Canvas c){c.save();c.translate(getBounds().left,getBounds().top);c.scale(getBounds().width()/24f,getBounds().height()/24f);p.setColor(MINT);p.setStyle(android.graphics.Paint.Style.STROKE);p.setStrokeWidth(1.8f);c.drawRoundRect(8,8,21,21,2,2,p);c.drawRoundRect(3,3,16,16,2,2,p);c.restore();}
                @Override public void setAlpha(int alpha){p.setAlpha(alpha);}
                @Override public void setColorFilter(android.graphics.ColorFilter f){p.setColorFilter(f);}
                @Override public int getOpacity(){return android.graphics.PixelFormat.TRANSLUCENT;}
            };
            android.graphics.drawable.LayerDrawable copyLayer=new android.graphics.drawable.LayerDrawable(new android.graphics.drawable.Drawable[]{copyIcon});copyLayer.setLayerSize(0,dp(22),dp(22));copyLayer.setLayerGravity(0,Gravity.CENTER);copy.setBackground(copyLayer);
            copy.setOnClickListener(v->copySensitiveProfileText(url));sourceRow.addView(copy,dp(44),dp(44));info.addView(sourceRow,-1,-2);
        }catch(Exception unavailable){info.addView(routeNote("Ссылка недоступна"));}
        EditText hours=field("Интервал, ч");
        CheckBox wifi=new CheckBox(this),consent=new CheckBox(this);
        boolean editable=entry.hasSource()&&app.state==State.IDLE&&!app.importing&&!app.checking&&!app.speedChecking;
        if(entry.hasSource()){
            LinearLayout schedule=routeCard(wrap);schedule.addView(text("Автообновление",16,INK,true));
            schedule.addView(routeNote(entry.schedule.enabled()?"Следующее: "+date.format(new java.util.Date(entry.schedule.nextAttemptAt)):"Выключено"));
            schedule.addView(routeNote("Интервал в часах · 0 — выключено, −1 — по провайдеру"));
            hours.setInputType(InputType.TYPE_CLASS_NUMBER|InputType.TYPE_NUMBER_FLAG_SIGNED);hours.setText(String.valueOf(entry.schedule.choiceHours));schedule.addView(hours,-1,-2);
            schedule.addView(routeNote("Интервал провайдера: "+(entry.schedule.providerHours>0?entry.schedule.providerHours+" ч":"не задан")));
            wifi.setText("Только Wi-Fi");palette.check(wifi);wifi.setTextColor(INK);wifi.setChecked(entry.schedule.wifiOnly);schedule.addView(wifi);
            consent.setText("Разрешить фоновые запросы без igLA VPN");palette.check(consent);consent.setTextColor(INK);consent.setChecked(entry.schedule.directAllowed);schedule.addView(consent);
            schedule.addView(routeNote("Обновление использует общие настройки подписок. При проверках оно откладывается; при ошибке старый список сохраняется."));
            hours.setEnabled(editable);wifi.setEnabled(editable);consent.setEnabled(editable);
        }
        LinearLayout historyCard=routeCard(wrap);
        Button history=button("История подписки ▾",BLUE,PANEL);historyCard.addView(history,-1,-2);
        TextView records=text(app.subscriptionHistory(entry.id),13,INK,false);records.setSingleLine(false);records.setVisibility(View.GONE);historyCard.addView(records,-1,-2);
        history.setOnClickListener(v->{boolean expand=records.getVisibility()!=View.VISIBLE;records.setVisibility(expand?View.VISIBLE:View.GONE);history.setText(expand?"История подписки ▴":"История подписки ▾");});
        AlertDialog.Builder builder=new AlertDialog.Builder(this).setTitle(entry.title).setView(body).setNegativeButton("Закрыть",null);
        if(editable)builder.setPositiveButton("Сохранить",null);
        AlertDialog dialog=builder.create();
        rename.setOnClickListener(v->{if(!subscriptionChangeBlocked()){dialog.dismiss();renameSubscription(entry);}});
        dialog.setOnShowListener(v->{if(editable)dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(button->{
            try{
                int interval=Integer.parseInt(hours.getText().toString().trim());
                if(!app.configureSubscriptionSource(entry.id,interval,wifi.isChecked(),consent.isChecked()))throw new IllegalArgumentException();
                dialog.dismiss();
            }catch(Exception invalid){hours.setError("Введите −1, 0 или 1–8760 и разрешите фоновые запросы");}
        });});
        dialog.show();styleRouteDialog(dialog);
    }
    private void showRoutingImport(){
        if(!BuildConfig.SINGLE_APK_TUN||!routingEditable())return;
        java.util.List<RoutingOffer> offers=app.routingOffers();
        java.util.List<String> titles=new java.util.ArrayList<>();
        titles.add("JSON / Base64 из буфера обмена");
        for(RoutingOffer offer:offers)titles.add(offer.name);
        new AlertDialog.Builder(this).setTitle("Предпросмотр маршрутизации").setItems(titles.toArray(new String[0]),(dialog,index)->{
            try{
                if(index>0){previewRoutingOffer(offers.get(index-1));return;}
                android.content.ClipboardManager cm=getSystemService(android.content.ClipboardManager.class);
                android.content.ClipData clip=cm==null?null:cm.getPrimaryClip();
                CharSequence raw=clip==null||clip.getItemCount()!=1?null:clip.getItemAt(0).getText();
                if(raw==null)throw new IllegalArgumentException("Скопируйте один текстовый профиль");
                previewRoutingOffer(RoutingOffer.parse(raw.toString()));
            }catch(Exception error){importNotice("Профиль не поддерживается или некорректен");}
        }).setNegativeButton("Отмена",null).show();
    }
    AlertDialog previewRoutingOffer(RoutingOffer offer){
        if(!BuildConfig.SINGLE_APK_TUN||!canEditRoutingNow())
            throw new IllegalStateException("Завершите проверки перед импортом");
        SettingsRepository repo=new SettingsRepository(this);
        RoutingOffer.Draft draft=offer.draft(repo.routing(),repo.dns(),repo.connection(),app.engines.mode());
        if(GeoStore.needed(draft.routing)&&!GeoStore.status(this).startsWith("Установлена"))
            throw new IllegalArgumentException("Сначала установите геобазы");
        return new AlertDialog.Builder(this).setTitle("Применить правила?")
            .setMessage(offer.preview(draft)).setNegativeButton("Отмена",null)
            .setPositiveButton("Применить",(dialog,which)->{
                try{
                    if(!canEditRoutingNow())throw new IllegalStateException();
                    // Re-evaluate the exact preview against current state; do
                    // not overwrite other edits made while the dialog is open.
                    RoutingOffer.Draft current=offer.draft(repo.routing(),repo.dns(),repo.connection(),app.engines.mode());
                    if(!current.routing.serialize().equals(draft.routing.serialize())||!current.dns.serialize().equals(draft.dns.serialize()))
                        throw new IllegalStateException();
                    repo.saveAll(repo.connection(),draft.routing,draft.dns);
                    routingChanged();
                    importNotice("Правила сохранены");
                }catch(Exception error){importNotice("Настройки не изменены; проверьте совместимость");}
            }).show();
    }

    private void importClipboard() {
        if(!importReady()) return;
        android.content.ClipboardManager clipboard=getSystemService(android.content.ClipboardManager.class);
        android.content.ClipData clip=clipboard==null?null:clipboard.getPrimaryClip();
        if(clip==null || clip.getItemCount()==0) { importNotice("Буфер обмена пуст"); return; }
        StringBuilder value=new StringBuilder();
        for(int i=0;i<clip.getItemCount();i++) {
            CharSequence text=clip.getItemAt(i).coerceToText(this);
            if(text!=null) {
                if(value.length()>0) value.append('\n');
                value.append(text);
            }
        }
        if(value.toString().trim().isEmpty()) { importNotice("Буфер обмена пуст"); return; }
        importPayload(value.toString());
    }

    private void autoConnect() {
        if(!BuildConfig.SINGLE_APK_TUN||app.state!=State.IDLE||app.importing||app.checking)return;
        BalanceSettings settings;
        try{settings=new SettingsRepository(this).balance();}
        catch(IllegalArgumentException bad){importNotice(bad.getMessage());return;}
        if(settings.plan(app.profiles.size(),app.selected,app.freshScanResults()).isEmpty()){
            importNotice("Сначала выполните массовую проверку серверов");return;
        }
        autoPending=true;scanPending=false;checkOnly=false;app.cancelChecks();requestVpn();
    }
    private void chooseServer(int index) { chooseServer(index,false); }
    private void chooseServer(int index,boolean confirmedWithoutByeDpi) {
        if(index<0 || index>=app.profiles.size() || app.importing) return;
        if(!NodeType.vpn(app.profiles.get(index))){showProfileActions(app.profiles.get(index));return;}
        if(app.state==State.IDLE&&ConnectionMode.read(this).localRouted()){app.select(index);importNotice("Сервер выбран для следующего VPN-подключения");return;}
        if(app.profiles.get(index).isAwg()&&(app.systemAlwaysOn||app.systemLockdown)){
            importNotice("AmneziaWG: отключите Always-on в настройках Android");return;
        }
        if(!confirmedWithoutByeDpi && ConnectionMode.read(this)==ConnectionMode.COMBINED
                && !(app.state==State.ACTIVE&&app.active==index) && !ChainSettings.udpExit(app.profiles.get(index)) && !supportsByeDpi(app.profiles.get(index))){
            Profile target=app.profiles.get(index);
            new AlertDialog.Builder(this).setTitle("ByeDPI не поддерживается")
                .setMessage("Выбранный сервер будет работать как обычный VPN без ByeDPI. Хотите подключиться к этому серверу?")
                .setNegativeButton("Отмена",null).setPositiveButton("Подключиться",(d,w)->chooseServer(app.profiles.indexOf(target),true)).show();
            return;
        }
        if(app.byeDpiMode){
            if(!modeReconnectPending()||!canChangeMode())return;
            if(app.state==State.ACTIVE&&index==app.active){showScreen(0);disconnect();return;}
            if(ByeDpiUdpPolicy.read(ByeDpiCatalog.prefs(this))==ByeDpiUdpPolicy.VPN&&!ByeDpiUdpPolicy.supports(app.profiles.get(index))){
                importNotice("Сервер не поддерживает UDP");return;
            }
            app.select(index);showScreen(0);reconnectMode();return;
        }
        app.hy2RetryTargets.clear();
        if(app.state==State.PERMISSION){
            if(GatewaySharingService.blocksVpn(this))return;
            // Reuse the outstanding Android consent request, not a second dialog.
            scanAfterStop=false;scanPending=false;scanResume=false;autoPending=false;checkOnly=false;pendingScanEngine=null;
            app.select(index);showScreen(0);return;
        }
        if(app.state==State.SCANNING||app.state==State.STARTING||app.state==State.SWITCHING
                ||(app.state==State.STOPPING&&(app.modeRestartPending||app.pendingHandoffTarget!=null))){
            if(GatewaySharingService.blocksVpn(this)||(app.state==State.SCANNING&&app.systemAlwaysOn))return;
            if(app.state==State.STARTING&&index==app.selected)return;
            Profile target=app.profiles.get(index);
            if(maybeOfferTransport(target,app.engines.mode(),false,()->{
                int next=app.profiles.indexOf(target);if(next>=0)chooseServer(next,confirmedWithoutByeDpi);
            }))return;
            scanAfterStop=false;scanPending=false;scanResume=false;autoPending=false;checkOnly=false;pendingScanEngine=null;
            try{
                startService(new Intent(this,TunnelService.class).setAction(TunnelService.REPLACE_PENDING));
            }catch(RuntimeException e){
                app.error("Не удалось сменить сервер");
                app.refresh();
                return;
            }
            // UI and service dispatch share the main thread. A subsequent tap
            // overwrites the target before the old serial worker finishes.
            app.pendingHandoffTarget=ProfileList.identity(target);
            app.update(State.STOPPING,"Отмена предыдущей операции · подключение выбранного сервера…");
            app.select(index);
            showScreen(0);
            return;
        }
        // The same server toggles its live connection; disconnect() also
        // handles attached Gateway sharing and system Always-on restrictions.
        if(app.state==State.ACTIVE && app.active==index){
            showScreen(0);
            scanAfterStop=false;scanPending=false;
            disconnect();return;
        }
        if(!canChoose())return;
        showScreen(0);
        app.select(index);
        startSelected(null);
    }

    private boolean canOpenProfileActions(){
        return !app.importing;
    }
    private void showProfileActions(Profile profile) {
        if(!canOpenProfileActions()||!app.profiles.contains(profile))return;
        if(!NodeType.vpn(profile)){
            String[] labels={"Копировать ссылку","Экспортировать","Скопировать в…","Удалить"};
            new AlertDialog.Builder(this).setTitle(ProfileList.displayName(profile))
                .setItems(labels,(d,i)->{
                    if(i==0)new AlertDialog.Builder(this).setTitle("Ссылка содержит данные доступа").setNegativeButton("Отмена",null).setPositiveButton("Копировать",(a,b)->copySensitiveProfileText(profile.raw)).show();
                    else if(i==1)exportSnapshot(ScanPolicy.serialize(Collections.singletonList(profile)),"igla-node.txt");
                    else if(i==2)showTransferSubscription(profile);
                    else if(canChoose())confirmDelete(profile,false);
                }).setNegativeButton("Закрыть",null).show();return;
        }
        java.util.List<String> actions=new java.util.ArrayList<>(java.util.Arrays.asList(
            "Подключить / переключить","Копировать ссылку","Экспортировать сервер (TXT)","Параметры"));
        // Scans own their immutable list snapshot. Read-only actions can use
        // the displayed profile even if a scan later prunes it.
        if(canChoose()){
            actions.add("Пресет транспорта");actions.add("Удалить");
        }
        actions.add("Скопировать в…");
        new AlertDialog.Builder(this).setTitle(ProfileList.displayName(profile))
                .setItems(actions.toArray(new String[0]),(d,w)->{
                    if("Скопировать в…".equals(actions.get(w))){showTransferSubscription(profile);return;}
                    if(w==0&&(!canOpenProfileActions()||!app.profiles.contains(profile)))return;
                    if(w>=4&&(!canChoose()||!app.profiles.contains(profile)))return;
                    switch(w){
                        case 0:chooseServer(app.profiles.indexOf(profile));break;
                        case 1:new AlertDialog.Builder(this).setTitle("Копировать ссылку?")
                                .setMessage("Ссылка содержит действующие данные доступа. Не публикуйте её.")
                                .setNegativeButton("Отмена",null)
                                .setPositiveButton("Копировать",(a,b)->copySensitiveProfileText(profile.raw)).show();break;
                        case 2:exportSnapshot(ScanPolicy.serialize(java.util.Collections.singletonList(profile)),"igla-vpn-profile.txt");break;
                        case 3:showProfileConfigs(profile);break;
                        case 4:showDpiProfileEditor(profile);break;
                        case 5:confirmDelete(profile,false);break;
                    }
                }).setNegativeButton("Отмена",null).show();
    }

    private void showTransferSubscription(Profile profile){
        showTransferSubscription(Collections.singletonList(profile),false);
    }
    private void showTransferSubscription(List<Profile> selectedProfiles,boolean bulk){
        if(subscriptionChangeBlocked())return;
        if(!canChoose()||app.checking||app.speedChecking||selectedProfiles.isEmpty()
            ||!new java.util.HashSet<>(app.profiles).containsAll(selectedProfiles)){
            importNotice("Завершите текущую операцию");return;
        }
        final String fromId=sourceFilter;
        final List<SubscriptionSources.Entry> targets=new ArrayList<>();
        try{
            List<SubscriptionSources.Entry> entries=app.subscriptionSources();
            if(NodeType.view(fromId)==null){
                SubscriptionSources.Entry source=SubscriptionSources.find(entries,fromId);
                if(source==null){importNotice("Текущая подписка больше не доступна");return;}
                for(Profile profile:selectedProfiles)
                    if(!source.members.contains(ProfileList.identity(profile))){
                        importNotice("Выберите серверы из текущей подписки");return;
                    }
            }
            for(SubscriptionSources.Entry entry:entries)
                if(!entry.id.equals(fromId)&&entry.type==NodeType.category(selectedProfiles.get(0)))targets.add(entry);
        }catch(RuntimeException e){importNotice("Не удалось открыть список подписок");return;}
        if(targets.isEmpty()){importNotice("Других подписок нет");return;}
        LinearLayout content=box(true);content.setPadding(dp(16),dp(4),dp(16),dp(8));
        ScrollView scroll=new ScrollView(this);LinearLayout rows=box(true);scroll.addView(rows);
        content.addView(scroll,-1,Math.min(dp(360),dp(50)*targets.size()));
        CheckBox move=new CheckBox(this);move.setText("Перенести");move.setTextColor(INK);move.setChecked(false);
        move.setEnabled(NodeType.view(fromId)==null&&(!SubscriptionSources.isBuiltin(fromId)||selectedProfiles.stream().noneMatch(app::isBuiltinProfile)));content.addView(move,-1,-2);
        if(NodeType.view(fromId)!=null){
            TextView note=text("Из общего пула можно только копировать",12,MUTED,false);
            note.setSingleLine(false);content.addView(note,-1,-2);
        }
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle(bulk?"Скопировать в… ("+selectedProfiles.size()+")":"Скопировать в…").setView(content)
            .setNegativeButton("Отмена",null).setPositiveButton("Подтвердить",null).create();
        final String[] selected={null};
        List<Button> buttons=new ArrayList<>();
        for(SubscriptionSources.Entry target:targets){
            Button row=button(target.title,INK,PANEL);row.setGravity(Gravity.START|Gravity.CENTER_VERTICAL);
            LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,dp(46));lp.bottomMargin=dp(4);rows.addView(row,lp);
            buttons.add(row);
            row.setOnClickListener(v->{
                selected[0]=target.id;
                for(Button item:buttons){
                    boolean chosen=item==row;
                    item.setTextColor(chosen?palette.onAccent:INK);
                    item.setBackground(new RippleDrawable(ColorStateList.valueOf(0x405588aa),shape(chosen?MINT:PANEL,14,0),null));
                    item.setSelected(chosen);
                }
                dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(true);
            });
        }
        dialog.setOnShowListener(v->{
            Button confirm=dialog.getButton(AlertDialog.BUTTON_POSITIVE);confirm.setEnabled(false);
            confirm.setOnClickListener(w->{
                if(selected[0]==null||subscriptionChangeBlocked())return;
                if(!canChoose()||app.checking||app.speedChecking){importNotice("Завершите текущую операцию");return;}
                try{
                    boolean changed=app.transferSubscriptionProfiles(selectedProfiles,fromId,selected[0],move.isChecked());
                    dialog.dismiss();
                    if(bulk){
                        if(changed)clearExportSelection();
                        importNotice(!changed?"Все выбранные серверы уже есть в подписке":
                            move.isChecked()?"Перенесено серверов: "+selectedProfiles.size():
                            "Выбранные серверы в подписке: "+selectedProfiles.size());
                    }else importNotice(!changed?"Сервер уже есть в выбранной подписке":move.isChecked()?"Сервер перенесён":"Сервер скопирован");
                }catch(IllegalArgumentException|IllegalStateException e){importNotice(e.getMessage());}
            });
        });
        dialog.show();
    }

    private boolean canCompareByeDpi(Profile profile){
        if(!canResetVpnSettings()||app.systemAlwaysOn||app.systemLockdown||!BuildConfig.SINGLE_APK_TUN
            ||!ByeDpiScanner.available(this)||profile.isAwg()||!app.profiles.contains(profile))return false;
        String mode=app.engines.dual()?EngineManager.AUTO:app.engines.mode();
        return app.engines.candidates(profile,mode).stream().anyMatch(ConnectionMode::compatible);
    }
    private void showByeDpiComparison(Profile profile){
        if(!canCompareByeDpi(profile))return;
        java.util.List<String> modes=new java.util.ArrayList<>();
        for(String mode:new String[]{EngineManager.XRAY,EngineManager.SING})
            if(app.engines.available(mode)&&app.engines.candidates(profile,mode).stream().anyMatch(ConnectionMode::compatible))modes.add(mode);
        if(modes.size()==2)modes.add(EngineManager.AUTO);
        if(modes.isEmpty())return;
        String[] choices=modes.stream().map(EngineManager::label).toArray(String[]::new);
        int initial=Math.max(0,modes.indexOf(app.engines.mode()));
        final int[] choice={initial};
        new AlertDialog.Builder(this).setTitle("Сравнить стратегии · "+ProfileList.displayName(profile))
            .setSingleChoiceItems(choices,initial,(dialog,which)->choice[0]=which)
            .setNegativeButton("Отмена",null)
            .setPositiveButton("Далее",(dialog,which)->{
                if(!canCompareByeDpi(profile))return;
                new AlertDialog.Builder(this).setTitle("Сравнительная проверка · "+choices[choice[0]])
                    .setMessage("Обычный VPN, ByeDPI без модификации, текущая (или первая из списка) и альтернативная стратегия.\n\nHTTPS через локальный прокси, без создания TUN. Те же параметры транспорта профиля, без сторонних цепочек. Результаты массовых проверок и текущая стратегия не изменятся. Сравнение можно остановить.")
                    .setNegativeButton("Отмена",null)
                    .setPositiveButton("Начать",(d,w)->requestByeDpiComparison(profile,modes.get(choice[0]))).show();
            }).show();
    }
    private void requestByeDpiComparison(Profile profile,String mode){
        if(!canCompareByeDpi(profile))return;
        app.cancelChecks();
        app.pendingByeDpiComparisonReport=null;
        app.pendingByeDpiComparison=new ByeDpiComparison.Request(profile,mode);
        app.update(State.PERMISSION,"Сравнение ByeDPI · разрешение VPN");
        try{
            Intent consent=VpnService.prepare(this);
            if(consent==null)startByeDpiComparisonService();
            else startActivityForResult(consent,BYEDPI_COMPARE_VPN);
        }catch(RuntimeException e){app.fail("Сравнение ByeDPI: не удалось запросить разрешение");}
    }
    private void startByeDpiComparisonService(){
        if(app.state!=State.PERMISSION||app.pendingByeDpiComparison==null)return;
        app.update(State.STARTING,"Сравнение ByeDPI · подготовка");
        try{startForegroundService(new Intent(this,TunnelService.class).setAction(TunnelService.BYEDPI_COMPARE));}
        catch(RuntimeException e){app.fail("Сравнение ByeDPI: не удалось запустить сервис");}
    }

    private void cancelTransportOffer(Profile profile){
        if(app.state==State.PERMISSION)app.update(State.IDLE,"Подключение отменено");
        else if(app.state==State.ACTIVE&&app.active>=0&&app.selected>=0
                &&app.selected<app.profiles.size()&&app.profiles.get(app.selected)==profile)app.select(app.active);
    }
    private boolean maybeOfferTransport(Profile profile,String mode,boolean manage,Runnable continuation){
        if(profile.isAwg())return false;
        if(!BuildConfig.SINGLE_APK_TUN||!resumed||app.importing||!app.profiles.contains(profile))return false;
        try{
            SettingsRepository repo=SettingsRepository.forServer(this,profile);
            ConnectionSettings options=new ProfileCatalog(this).transportFields(repo.transportId()).connectionFor(profile,repo.connection());
            // Do not silently move an explicitly chosen core. For a regular
            // connection offer the compatible "Оба" mode only after consent.
            if(!manage&&mode.equals(app.engines.mode())&&!EngineManager.AUTO.equals(mode)
                    &&app.engines.available(EngineManager.AUTO)&&app.engines.connectSelection(profile,mode,new ProfileCatalog(this).transportFields(repo.transportId())).candidates.isEmpty()
                    &&(app.state==State.IDLE||app.state==State.PERMISSION||app.state==State.ACTIVE)){
                EngineManager.TransportPreview alternative=app.engines.transportPreview(profile,EngineManager.AUTO,options,repo.effectiveRouting(),repo.dns());
                if(alternative.hasUsable||!alternative.omissions.isEmpty()){
                    String reason=app.engines.connectSelection(profile,mode,new ProfileCatalog(this).transportFields(repo.transportId())).diagnostic;
                    AlertDialog choose=new AlertDialog.Builder(this).setTitle("Ядро несовместимо с сервером")
                        .setMessage(ProfileList.displayName(profile)+"\n"+reason+"\n\nВыбрать «Оба», чтобы проверить совместимое ядро? Если маскировка несовместима, потребуется отдельное разрешение.")
                        .setNegativeButton("Отмена",(d,w)->cancelTransportOffer(profile))
                        .setPositiveButton("Выбрать Оба",(d,w)->{
                            if(!resumed||!app.profiles.contains(profile)||!mode.equals(app.engines.mode()))return;
                            if(app.state==State.ACTIVE){
                                int index=app.profiles.indexOf(profile);
                                if(index>=0){app.select(index);startSelected(EngineManager.AUTO);}
                            }else if(app.state==State.IDLE||app.state==State.PERMISSION){
                                app.engines.mode(EngineManager.AUTO);
                                if(continuation!=null)continuation.run();else app.refresh();
                            }
                        }).create();
                    choose.setOnCancelListener(d->cancelTransportOffer(profile));choose.show();return true;
                }
            }
            if(options.optionalMask()==0)return false;
            EngineManager.TransportPreview preview=app.engines.transportPreview(profile,mode,options,repo.effectiveRouting(),repo.dns());
            if(preview.omissions.isEmpty()||(!manage&&preview.hasUsable))return false;
            StringBuilder body=new StringBuilder(ProfileList.displayName(profile)).append("\n\nДля этого сервера несовместимы следующие глобальные параметры:");
            for(java.util.Map.Entry<String,Integer> item:preview.omissions.entrySet())
                body.append("\n• ").append(item.getKey()).append(": ").append(ConnectionSettings.optionalNames(item.getValue()));
            body.append("\n\nРазрешить подключение без перечисленных параметров? Остальные настройки, исходная конфигурация сервера и проверка TLS сохраняются. Маскировка может стать менее эффективной. Разрешение действует только для указанного сервера и текущих настроек.");
            final String signature=options.transportSignature();
            final java.util.Map<String,Integer> accepted=new java.util.LinkedHashMap<>(preview.omissions);
            AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Совместимость маскировки").setMessage(body.toString())
                .setNegativeButton("Отмена",(d,w)->{if(!manage)cancelTransportOffer(profile);})
                .setPositiveButton(manage?"Разрешить":"Разрешить и подключить",(d,w)->{
                    try{
                        if(!resumed||app.importing||!app.profiles.contains(profile))throw new IllegalStateException();
                        SettingsRepository current=SettingsRepository.forServer(this,profile);
                        ConnectionSettings currentOptions=new ProfileCatalog(this).transportFields(current.transportId()).connectionFor(profile,current.connection());
                        if(!signature.equals(currentOptions.transportSignature()))throw new IllegalStateException();
                        EngineManager.TransportPreview now=app.engines.transportPreview(profile,mode,currentOptions,current.effectiveRouting(),current.dns());
                        if(!accepted.equals(now.omissions)||!app.engines.saveTransportConsent(profile,currentOptions,accepted))throw new IllegalStateException();
                        importNotice("Индивидуальное разрешение сохранено");
                        if(continuation!=null)continuation.run();else app.refresh();
                    }catch(Exception invalid){
                        if(!manage)cancelTransportOffer(profile);
                        importNotice("Настройки изменились. Повторите действие.");
                    }
                }).create();
            dialog.setOnCancelListener(d->{if(!manage)cancelTransportOffer(profile);});
            dialog.show();return true;
        }catch(Exception|LinkageError invalid){return false;}
    }
    private void showTransportAdaptation(Profile profile){
        if(app.importing||!app.profiles.contains(profile))return;
        if(app.engines.hasTransportConsent(profile)){
            new AlertDialog.Builder(this).setTitle("Адаптация маскировки · "+ProfileList.displayName(profile))
                .setMessage("Для этого сервера ранее сохранено индивидуальное разрешение. Оно действует только при совпадении настроек и ядра. Сброс применяется при следующем подключении.")
                .setNegativeButton("Закрыть",null)
                .setPositiveButton("Сбросить разрешение",(d,w)->{
                    if(app.profiles.contains(profile)&&app.engines.clearTransportConsent(profile))app.refresh();
                }).show();return;
        }
        if(!maybeOfferTransport(profile,app.engines.mode(),true,null))
            new AlertDialog.Builder(this).setTitle("Адаптация маскировки")
                .setMessage("Нет доступных исключений для текущих настроек и выбранного ядра.")
                .setPositiveButton("Закрыть",null).show();
    }
    private void choosePresetTlsServer(String id){
        ProfileCatalog catalog=new ProfileCatalog(this);
        List<Profile> servers=new ArrayList<>();
        for(Profile p:app.profiles)if(Hy2TlsPolicy.supportsTls(p)&&id.equals(catalog.serverTransport(p)))servers.add(p);
        if(servers.isEmpty()){importNotice("Нет TLS-серверов с этим пресетом");return;}
        Profile selected=selectedTransportServer();
        if(servers.size()==1){showHy2Trust(servers.get(0));return;}
        String[] labels=servers.stream().map(ProfileList::displayName).toArray(String[]::new);
        new AlertDialog.Builder(this).setTitle("Проверка сертификата · сервер")
            .setSingleChoiceItems(labels,servers.indexOf(selected),(d,index)->{d.dismiss();showHy2Trust(servers.get(index));})
            .setNegativeButton("Закрыть",null).show();
    }
    private boolean canEditHy2(Profile profile){
        return canChangeMode()&&(app.state==State.IDLE||app.state==State.ACTIVE)&&!app.speedChecking&&app.profiles.contains(profile)&&Hy2TlsPolicy.supportsTls(profile);
    }
    private void saveHy2Trust(Profile profile,String mode,String pin){
        try{
            if(!canEditHy2(profile))throw new IllegalStateException("Отключите VPN и завершите проверку");
            if(!app.saveHy2Trust(profile,Hy2TlsPolicy.of(mode,pin)))throw new IllegalStateException("Не удалось сохранить TLS-политику");
            if(profile.equals(selectedTransportServer())&&!ConnectionMode.noVpnEnabled(this))presetSaved(true);
            String engine=app.engines.mode();
            String advice=Hy2TlsPolicy.XRAY_PIN.equals(mode)&&EngineManager.SING.equals(engine)?" · выберите Xray или Оба":
                (Hy2TlsPolicy.SING_PIN.equals(mode)||Hy2TlsPolicy.INSECURE.equals(mode))&&EngineManager.XRAY.equals(engine)?" · выберите sing-box или Оба":"";
            importNotice("TLS-политика сохранена для этого сервера"+advice);
        }catch(IllegalArgumentException|IllegalStateException invalid){
            importNotice(invalid.getMessage());
        }
    }
    private void showHy2Trust(Profile profile){
        if(!canEditHy2(profile)){importNotice("Отключите VPN и завершите проверку");return;}
        Hy2TlsPolicy current=app.engines.hy2Trust(profile);
        String[] modes={Hy2TlsPolicy.DEFAULT,Hy2TlsPolicy.XRAY_PIN,Hy2TlsPolicy.SING_PIN,Hy2TlsPolicy.INSECURE};
        String[] labels={"Проверять сертификат (по умолчанию)","SHA-256 сертификата · Xray","SHA-256 ключа SPKI · sing-box","Не проверять сертификат · sing-box (небезопасно)"};
        for(int i=0;i<modes.length;i++)if(modes[i].equals(current.mode))labels[i]="✓ "+labels[i];
        new AlertDialog.Builder(this).setTitle("TLS · "+ProfileList.displayName(profile))
            .setItems(labels,(dialog,index)->{
                if(!canEditHy2(profile))return;
                String mode=modes[index];
                if(index!=0&&Hy2TlsPolicy.sourceHasTrust(profile)){importNotice("В ссылке уже задана TLS-политика; изменить её через пресет нельзя");return;}
                if(index==0){saveHy2Trust(profile,mode,"");return;}
                if(index==3){
                    new AlertDialog.Builder(this).setTitle("Разрешить недоверенный сертификат?")
                        .setMessage("Подлинность сервера не проверяется: возможен перехват соединения и данных. Разрешение действует только для выбранного сервера в sing-box и не экспортируется. Используйте только если доверяете серверу.")
                        .setNegativeButton("Отмена",null).setPositiveButton("Разрешить для сервера",(d,w)->saveHy2Trust(profile,mode,"")).show();
                    return;
                }
                LinearLayout body=box(true);body.setPadding(dp(16),dp(8),dp(16),dp(8));
                TextView note=text(index==1?"SHA-256 DER-сертификата (64 hex-символа).":"SHA-256 публичного ключа SPKI (Base64).",14,INK,false);note.setSingleLine(false);body.addView(note);
                TextView warning=text("Получите отпечаток у доверенного владельца сервера. Проверяется закреплённая криптографическая идентичность; обычное доверие CA может не требоваться.",13,MUTED,false);warning.setSingleLine(false);body.addView(warning);
                EditText input=relayPasteField(body,"Отпечаток",index==1?"SHA-256 (hex)":"SHA-256 (Base64)",mode.equals(current.mode)?current.pin:"");input.setSingleLine(true);
                styleForm(body);
        AlertDialog pinDialog=new AlertDialog.Builder(this).setTitle(labels[index]).setView(body).setNegativeButton("Отмена",null).setPositiveButton("Сохранить",null).create();
                pinDialog.show();
                pinDialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
                    try{Hy2TlsPolicy.of(mode,input.getText().toString());}
                    catch(IllegalArgumentException invalid){input.setError(invalid.getMessage());return;}
                    saveHy2Trust(profile,mode,input.getText().toString());pinDialog.dismiss();
                });
            }).setNegativeButton("Закрыть",null).show();
    }

    private EditText dpiField(LinearLayout parent,String label,String hint,String value){
        TextView caption=text(label,14,INK,false);caption.setSingleLine(false);formAdd(parent,caption,0,4);
        EditText input=field(hint);input.setSingleLine(true);input.setText(value);formAdd(parent,input,0,8);return input;
    }

    private Profile selectedTransportServer(){
        int index=app.state==State.ACTIVE&&app.active>=0?app.active:app.selected;
        return index>=0&&index<app.profiles.size()?app.profiles.get(index):null;
    }
    private void showDpiProfileEditor(Profile profile) {
        if(!dnsEditAllowed())return;
        ProfileCatalog catalog=new ProfileCatalog(this);
        List<String> choices=new ArrayList<>(catalog.ids(ProfileCatalog.Kind.TRANSPORT));
        choices.add(0,"default");
        String current=catalog.serverTransport(profile);
        String[] labels=choices.stream().map(id->"default".equals(id)?"По умолчанию · "+catalog.label(ProfileCatalog.Kind.TRANSPORT,catalog.id(ProfileCatalog.Kind.TRANSPORT,ProfileCatalog.Use.VPN)):catalog.label(ProfileCatalog.Kind.TRANSPORT,id)).toArray(String[]::new);
        new AlertDialog.Builder(this).setTitle("Пресет транспорта · "+ProfileList.displayName(profile))
            .setSingleChoiceItems(labels,catalog.hasServerAssignment(profile)?choices.indexOf(catalog.serverAssignmentValue(profile)):choices.indexOf(current),(d,i)->{
                try{
                    if(!dnsEditAllowed())return;
                    catalog.assignServerTransport(profile,choices.get(i));d.dismiss();
                    presetSaved(app.state==State.ACTIVE&&app.active>=0&&app.active<app.profiles.size()&&app.profiles.get(app.active)==profile&&!ConnectionMode.noVpnEnabled(this));
                }catch(RuntimeException e){importNotice(e.getMessage());}
            }).setNeutralButton("Редактировать",(d,w)->showNamedTransportProfile(current)).setNegativeButton("Закрыть",null).show();
    }

    private TextView parameterCell(String value,boolean heading,int color){
        TextView cell=text(value,heading?13:14,color,heading);
        cell.setSingleLine(false);cell.setEllipsize(null);
        cell.setPadding(dp(9),dp(10),dp(9),dp(10));
        cell.setGravity(Gravity.TOP|Gravity.START);
        cell.setTextIsSelectable(!heading);
        return cell;
    }

    private void parameterRow(LinearLayout table,String label,String value,boolean heading,int index){
        LinearLayout row=box(false);row.setGravity(Gravity.TOP);row.setBaselineAligned(false);
        row.setBackgroundColor(heading?SELECTED:index%2==0?PANEL:BG);
        TextView left=parameterCell(label,heading,heading?MINT:MUTED);
        TextView right=parameterCell(value,heading,heading?MINT:INK);
        row.addView(left,new LinearLayout.LayoutParams(0,-2,0.42f));
        row.addView(right,new LinearLayout.LayoutParams(0,-2,0.58f));
        table.addView(row,-1,-2);
        View divider=new View(this);divider.setBackgroundColor(EDGE);table.addView(divider,-1,dp(1));
    }

    private void parameterTable(LinearLayout parent,String title,java.util.List<ProfileParameters.Row> rows){
        LinearLayout card=box(true);card.setBackground(shape(PANEL,16,EDGE));card.setClipToOutline(true);
        TextView heading=text(title,16,INK,true);heading.setSingleLine(false);heading.setEllipsize(null);
        heading.setPadding(dp(12),dp(12),dp(12),dp(10));card.addView(heading,-1,-2);
        parameterRow(card,"Параметр","Значение",true,0);
        int index=0;
        for(ProfileParameters.Row row:rows)parameterRow(card,row.label,row.value,false,index++);
        addCard(parent,card);
    }

    private void appendProfileParameters(LinearLayout parent,Profile profile,String engine){
        try{
            String compiled=app.engines.compileForDisplay(profile,engine);
            parameterTable(parent,engine+" · параметры конфигурации",
                    ProfileParameters.rows(compiled,EngineManager.XRAY.equals(engine),true));
        }catch(XrayConfig.InvalidProfile unsupported){
            TextView reason=text(engine+" · "+unsupported.getMessage()+". Исходные параметры приведены выше.",14,MUTED,false);
            reason.setSingleLine(false);reason.setEllipsize(null);reason.setPadding(dp(8),dp(6),dp(8),dp(10));parent.addView(reason,-1,-2);
        }catch(Exception|LinkageError failure){
            TextView reason=text(engine+" · конфигурацию сформировать не удалось. Исходные параметры приведены выше.",14,MUTED,false);
            reason.setSingleLine(false);reason.setEllipsize(null);parent.addView(reason,-1,-2);
        }
    }

    private void showProfileConfigs(Profile profile) {
        LinearLayout form=box(true);form.setPadding(dp(12),dp(8),dp(12),dp(8));
        parameterTable(form,"Исходные параметры сервера",ProfileParameters.source(profile));
        String trustNotice=app.engines.hy2Notice(profile);
        if(!trustNotice.isEmpty()){
            TextView notice=text(trustNotice,14,PEACH,false);notice.setSingleLine(false);notice.setPadding(dp(8),dp(6),dp(8),dp(6));form.addView(notice,-1,-2);
        }
        if(app.engines.hasTransportConsent(profile)){
            TextView adaptation=text("Адаптация маскировки: индивидуальное разрешение сохранено.",14,PEACH,false);
            adaptation.setSingleLine(false);form.addView(adaptation,-1,-2);
        }
        if(!profile.isAwg()){appendProfileParameters(form,profile,EngineManager.XRAY);
        appendProfileParameters(form,profile,EngineManager.SING);}
        if(!profile.isAwg()){
            Button audit=button("Совместимость параметров",BLUE,PANEL);
            audit.setOnClickListener(v->showCapabilityAudit(profile));
            form.addView(audit,-1,dp(48));
        }
        ScrollView scroll=new ScrollView(this);scroll.addView(form);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle(ProfileList.displayName(profile))
                .setView(scroll).setPositiveButton("Закрыть",null).create();
        
        dialog.show();
        
    }

    private void showCapabilityAudit(Profile profile){
        LinearLayout body=box(true);body.setPadding(dp(12),dp(8),dp(12),dp(8));
        TextView status=text("Сравнение исходной и изменённых конфигураций…",14,MUTED,false);
        body.addView(status);
        ScrollView scroll=new ScrollView(this);scroll.addView(body);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Совместимость параметров")
            .setView(scroll).setPositiveButton("Закрыть",null).create();
        dialog.show();
        
        new Thread(()->{
            java.util.Map<String,CapabilityRegistry.Audit> results=new java.util.LinkedHashMap<>();
            for(String engine:new String[]{EngineManager.XRAY,EngineManager.SING}){
                if(app.engines.available(engine))
                    results.put(engine,CapabilityRegistry.inspect(profile,p->app.engines.compileForDisplay(p,engine)));
            }
            runOnUiThread(()->{
                if(isFinishing()||isDestroyed()||!dialog.isShowing())return;
                status.setText("Проверяется преобразование ссылки в JSON. Изменение JSON не подтверждает поддержку ядром или работу сети. Сервер не изменяется.");
                for(java.util.Map.Entry<String,CapabilityRegistry.Audit> entry:results.entrySet()){
                    CapabilityRegistry.Audit result=entry.getValue();
                    java.util.List<ProfileParameters.Row> rows=new java.util.ArrayList<>();
                    if(!result.error.isEmpty())rows.add(new ProfileParameters.Row("Генерация",result.error));
                    for(java.util.Map.Entry<String,CapabilityRegistry.Status> field:result.fields.entrySet())
                        rows.add(new ProfileParameters.Row(field.getKey(),field.getValue().label));
                    if(result.truncated)rows.add(new ProfileParameters.Row("Лимит","Проверено не более "+CapabilityRegistry.LIMIT+" параметров"));
                    if(rows.isEmpty())rows.add(new ProfileParameters.Row("URI","Нет дополнительных параметров"));
                    parameterTable(body,entry.getKey(),rows);
                }
            });
        },"igla-capability-audit").start();
    }

    private void copySensitiveProfileText(String snapshot) {
        android.content.ClipboardManager cm=getSystemService(android.content.ClipboardManager.class);
        android.content.ClipData data=android.content.ClipData.newPlainText(getString(R.string.app_name),snapshot);
        if(Build.VERSION.SDK_INT>=33) {
            android.os.PersistableBundle extras=new android.os.PersistableBundle();
            extras.putBoolean("android.content.extra.IS_SENSITIVE",true);
            data.getDescription().setExtras(extras);
        }
        cm.setPrimaryClip(data);
        importNotice("Конфигурация скопирована");
    }

    private void confirmDelete(Profile profile,boolean all) {
        if(!all&&app.isBuiltinProfile(profile)){importNotice("Встроенные серверы нельзя удалить");return;}
        if(!canChoose() || app.profiles.isEmpty()) return;
        new AlertDialog.Builder(this).setTitle(all?"Очистить весь список?":"Удалить сервер?")
                .setMessage((all?"Будут удалены пользовательские конфигурации. Встроенные серверы сохранятся.":"Будет удалена выбранная конфигурация.")
                        +""
                        +(app.state==State.ACTIVE?" Активный VPN будет отключён.":""))
                .setNegativeButton("Отмена",null).setPositiveButton(all?"Очистить":"Удалить",(d,w)->{
                    if(!canChoose()) return;
                    boolean active=app.state==State.ACTIVE;
                    if(app.queueListEdit(profile,all) && active) disconnect();
                }).show();
    }

    private void showProtocolChoice() {
        LinearLayout wrap=box(true);
        wrap.setPadding(dp(20),dp(8),dp(20),dp(8));
        NodeType kind=app.subscriptionType(sourceFilter);
        String[] labels,values;
        switch(kind){
            case PROXY: labels=new String[]{"Все","SOCKS5","SOCKS4","SOCKS4a","HTTP","HTTPS","SSH"};values=new String[]{"","socks","socks4","socks4a","http","https","ssh"};break;
            case RELAY: labels=new String[]{"Все","TURN","TURN TLS","DNSTT","DNS tunnel","API","ICMP","MASQUE","WebRTC","S3","Yandex S3","VK S3","Selectel S3"};values=new String[]{"","turn","turns","dnstt_ssh","dns_tunnel","api_relay","icmp_relay","masque_relay","webrtc_relay","s3","yandex_s3","vk_s3","selectel_s3"};break;
            case DNS: labels=new String[]{"Все","UDP","TCP","DoH","DoT","DoQ","DoH3","DNSCrypt"};values=new String[]{"","dns","dns+tcp","doh","dot","doq","doh3","sdns"};break;
            default: labels=new String[]{"Все","VLESS","VMess","Shadowsocks","Trojan","Hysteria2","WireGuard","AmneziaWG","TUIC","SOCKS5","SOCKS4","SOCKS4a","HTTP","HTTPS","SSH"};values=new String[]{"","vless","vmess","ss","trojan","hysteria2","wireguard","amneziawg","tuic","socks","socks4","socks4a","http","https","ssh"};
        }
        Button protocol=filterMultiChoice(wrap,"Протокол",labels,values,protocolFilter);
        if(kind!=NodeType.VPN){
            new AlertDialog.Builder(this).setTitle("Фильтры").setView(wrap).setNegativeButton("Отмена",null)
                .setNeutralButton("Сбросить",(d,w)->{protocolFilter="";serverPage=0;clearExportSelection();adapter.rebuild();render();})
                .setPositiveButton("Применить",(d,w)->{protocolFilter=filterValue(protocol);serverPage=0;clearExportSelection();adapter.rebuild();render();}).show();return;
        }
        Button security=filterMultiChoice(wrap,"Безопасность",new String[]{"Все","TLS","REALITY","Без TLS / REALITY"},new String[]{"","TLS","REALITY","none"},securityFilter);
        Button transport=filterMultiChoice(wrap,"Транспорт",new String[]{"Все","TCP","UDP","WebSocket","gRPC","XHTTP","HTTPUpgrade","QUIC","mKCP","HTTP/2"},new String[]{"","TCP","UDP","WebSocket","gRPC","XHTTP","HTTPUpgrade","QUIC","mKCP","HTTP/2"},transportFilter);
        Button flow=filterMultiChoice(wrap,"Flow",new String[]{"Все","Vision","Без Vision"},new String[]{"","Vision","none"},flowFilter);
        Button bye=filterMultiChoice(wrap,"ByeDPI",new String[]{"Все","Совместимые","Несовместимые"},new String[]{"","yes","no"},byeDpiFilter);
        String[] sortLabels={"Ручная","TCP-пинг","HTTPS-пинг"};
        Button sort=button("Сортировка: "+sortLabels[latencySort],INK,0x00000000);sort.setBackgroundColor(android.graphics.Color.TRANSPARENT);
        sort.setTag(latencySort);sort.setTextColor(latencySort==0?INK:BLUE);
        sort.setOnClickListener(v->new AlertDialog.Builder(this).setTitle("Сортировка внутри групп")
            .setSingleChoiceItems(sortLabels,(Integer)sort.getTag(),(d,w)->{sort.setTag(w);sort.setTextColor(w==0?INK:BLUE);sort.setText("Сортировка: "+sortLabels[w]);d.dismiss();}).show());
        wrap.addView(sort);
        CheckBox ipGrouping=new CheckBox(this);ipGrouping.setText("Группировка по IP / адресу сервера");ipGrouping.setChecked(groupByIp);palette.check(ipGrouping);wrap.addView(ipGrouping);
        Button pageChoice=button("Серверов на странице: "+pageSize,INK,0x00000000);pageChoice.setTag(pageSize);
        int[] sizes={50,100,200,300};String[] sizeLabels={"50","100","200","300"};
        pageChoice.setOnClickListener(v->{int selected=0;for(int i=0;i<sizes.length;i++)if(sizes[i]==(Integer)pageChoice.getTag())selected=i;
            new AlertDialog.Builder(this).setTitle("Серверов на странице").setSingleChoiceItems(sizeLabels,selected,(d,w)->{pageChoice.setTag(sizes[w]);pageChoice.setText("Серверов на странице: "+sizes[w]);d.dismiss();}).setNegativeButton("Отмена",null).show();
        });wrap.addView(pageChoice);
        ScrollView scroll=new ScrollView(this);scroll.addView(wrap);
        new AlertDialog.Builder(this).setTitle("Фильтры серверов").setView(scroll)
            .setNegativeButton("Отмена",null)
            .setNeutralButton("Сбросить",(d,w)->{protocolFilter=securityFilter=transportFilter=flowFilter=byeDpiFilter="";latencySort=0;serverPage=0;setIpGrouping(false);adapter.rebuild();render();})
            .setPositiveButton("Применить",(d,w)->{
                protocolFilter=filterValue(protocol);securityFilter=filterValue(security);transportFilter=filterValue(transport);
                flowFilter=filterValue(flow);byeDpiFilter=filterValue(bye);latencySort=(Integer)sort.getTag();pageSize=(Integer)pageChoice.getTag();getPreferences(MODE_PRIVATE).edit().putInt("serverPageSize",pageSize).apply();serverPage=0;setIpGrouping(ipGrouping.isChecked());adapter.rebuild();render();
            }).show();
    }
    private Button filterMultiChoice(LinearLayout wrap,String title,String[] labels,String[] values,String current){
        LinearLayout row=box(false);row.setGravity(Gravity.CENTER_VERTICAL);
        row.addView(text(title,14,INK,true),new LinearLayout.LayoutParams(0,-2,1));
        Button button=button("",INK,0x00000000);
        button.setBackgroundColor(android.graphics.Color.TRANSPARENT);button.setPadding(dp(14),dp(10),dp(14),dp(10));
        button.setSingleLine(true);button.setEllipsize(TextUtils.TruncateAt.END);
        button.setTag(current);
        button.setText(filterSummary(current,labels,values)+" ▾");
        button.setTextColor(ServerFilters.values(current).isEmpty()?INK:BLUE);
        button.setContentDescription(title+": "+filterSummary(current,labels,values));
        button.setOnClickListener(v->{
            java.util.Set<String> selected=ServerFilters.values(filterValue(button));
            String[] choices=Arrays.copyOfRange(labels,1,labels.length);
            boolean[] checked=new boolean[choices.length];
            for(int i=0;i<checked.length;i++)checked[i]=selected.isEmpty()||selected.contains(values[i+1]);
            if(selected.isEmpty())for(int i=1;i<values.length;i++)selected.add(values[i]);
            new AlertDialog.Builder(this).setTitle(title)
                .setMultiChoiceItems(choices,checked,(dialog,index,on)->{
                    if(on)selected.add(values[index+1]);else selected.remove(values[index+1]);
                })
                .setNegativeButton("Отмена",null)
                .setNeutralButton("Все",(d,w)->setFilterChoice(button,title,"",labels,values))
                .setPositiveButton("Готово",(d,w)->setFilterChoice(button,title,ServerFilters.encode(selected,values),labels,values))
                .show();
        });
        row.addView(button,new LinearLayout.LayoutParams(0,dp(48),1));
        LinearLayout.LayoutParams filterRowParams=new LinearLayout.LayoutParams(-1,-2);filterRowParams.bottomMargin=dp(4);wrap.addView(row,filterRowParams);
        return button;
    }
    private void setFilterChoice(Button button,String title,String value,String[] labels,String[] values){
        button.setTag(value);
        String summary=filterSummary(value,labels,values);
        button.setText(summary+" ▾");
        button.setTextColor(ServerFilters.values(value).isEmpty()?INK:BLUE);
        button.setContentDescription(title+": "+summary);
    }
    private static String filterSummary(String current,String[] labels,String[] values){
        java.util.Set<String> selected=ServerFilters.values(current);
        if(selected.isEmpty())return labels[0];
        java.util.List<String> names=new java.util.ArrayList<>();
        for(int i=1;i<values.length;i++)if(selected.contains(values[i]))names.add(labels[i]);
        return names.size()>2?"Выбрано: "+names.size():String.join(", ",names);
    }
    private String filterValue(Button button){return (String)button.getTag();}
    private boolean matchesAdvancedFilters(int index){
        java.util.List<String> tokens=java.util.Arrays.asList(ProfileList.connectionAt(displayed,index).split(" · "));
        if(!ServerFilters.security(securityFilter,tokens))return false;
        if(!ServerFilters.any(transportFilter,tokens::contains))return false;
        if(!ServerFilters.flow(flowFilter,tokens))return false;
        return byeDpiFilter.isEmpty()||ServerFilters.byeDpi(byeDpiFilter,supportsByeDpi(displayed.get(index)));
    }

    private void showImport() {
        EditText input = field(getString(R.string.server_hint));
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setSingleLine(false);
        input.setMaxLines(5);
        input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        LinearLayout wrap = box(true);
        wrap.setPadding(dp(20), dp(12), dp(20), 0);
        wrap.addView(input, -1, -2);
        styleForm(wrap);
        new AlertDialog.Builder(this).setTitle("Импорт серверов")
                .setMessage("Вставьте HTTPS-ссылку, профили или Base64. Серверы будут добавлены без очистки списка.")
                .setView(wrap).setNegativeButton("Отмена", null)
                .setPositiveButton(R.string.import_servers, (d, which) -> {
                    String value = input.getText().toString().trim();
                    if (!value.isEmpty() && canChoose()) importPayload(value,false,true);
                }).show();
    }

    private static final class SettingsPage<T> {
        final String title,help;
        final LinearLayout form;
        final java.util.function.Supplier<T> read;
        SettingsPage(String title,String help,LinearLayout form,java.util.function.Supplier<T> read) {
            this.title=title;this.help=help;this.form=form;this.read=read;
        }
    }
    private static final class ScanOptions {
        final double minimum;final long ping;final boolean tun,delete;final ScanTimeouts timeouts;
        ScanOptions(double minimum,long ping,boolean tun,boolean delete,ScanTimeouts timeouts) {
            if(!Double.isFinite(minimum)||minimum<0.1||minimum>1000||ping<1||ping>60000)
                throw new IllegalArgumentException("Проверка: скорость 0,1–1000 Мбит/с, задержка 1–60000 мс");
            this.minimum=minimum;this.ping=ping;this.tun=tun;this.delete=delete;this.timeouts=timeouts;
        }
    }
    private static final class GeneralOptions {
        final String engine;final boolean autoSpeed;
        GeneralOptions(String engine,boolean autoSpeed){this.engine=engine;this.autoSpeed=autoSpeed;}
    }
    private SettingsPage<GeneralOptions> enginePage() {
        LinearLayout wrap=box(true);
        java.util.List<String> modes=new java.util.ArrayList<>();
        for(String mode:new String[]{EngineManager.AUTO,EngineManager.XRAY,EngineManager.SING})
            if(app.engines.available(mode))modes.add(mode);
        wrap.addView(text("Ядро для подключений и проверки",16,INK,true));
        Spinner choice=new Spinner(this);
        choice.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,modes.stream().map(EngineManager::label).toArray(String[]::new)));
        choice.setSelection(Math.max(0,modes.indexOf(app.engines.mode())));
        choice.setTag("settings-engine");wrap.addView(choice,-1,-2);
        Button versions=button("Версии ядер",BLUE,PANEL);
        versions.setOnClickListener(v->new AlertDialog.Builder(this).setTitle("Движки")
            .setMessage(app.engines.versions()).setPositiveButton("Закрыть",null).show());
        wrap.addView(versions);
        CheckBox autoSpeed=new CheckBox(this);autoSpeed.setText("Автоматический замер скорости при подключении");
        autoSpeed.setChecked(new SettingsRepository(this).autoMeasureSpeed());wrap.addView(autoSpeed);
        return new SettingsPage<>("Общие","Выберите Xray, sing-box или Авто. В режиме Авто приложение выбирает совместимый движок. При подключении по умолчанию выполняется один короткий замер скорости (256 КиБ). Автозамер можно выключить для экономии заряда; обязательная проверка VPN сохраняется. Скорость можно повторно измерить вручную на главной.",wrap,()->new GeneralOptions(modes.get(choice.getSelectedItemPosition()),autoSpeed.isChecked()));
    }
    private SettingsPage<ScanOptions> scanPage(ScanOptions initial) {
        LinearLayout wrap=box(true);
        wrap.addView(text("Максимальная задержка, мс",14,INK,false));
        EditText ping=field("3000");ping.setInputType(InputType.TYPE_CLASS_NUMBER);ping.setText(String.valueOf(initial.ping));ping.setTag("scan-dialog-ping");wrap.addView(ping,-1,-2);
        wrap.addView(text("Минимальная скорость, Мбит/с",14,INK,false));
        EditText speed=field("2.0");speed.setInputType(InputType.TYPE_CLASS_NUMBER|InputType.TYPE_NUMBER_FLAG_DECIMAL);speed.setText(String.valueOf(initial.minimum));speed.setTag("scan-dialog-speed");wrap.addView(speed,-1,-2);
        // Store valid threshold edits immediately, even if the dialog is closed.
        ping.addTextChangedListener(new TextWatcher(){
            public void beforeTextChanged(CharSequence x,int st,int count,int after){}
            public void onTextChanged(CharSequence x,int st,int before,int count){}
            public void afterTextChanged(Editable x){try{
                long value=Long.parseLong(x.toString().trim());if(value>=1&&value<=60000)
                    getPreferences(MODE_PRIVATE).edit().putLong("scanMaxPing",value).apply();
            }catch(NumberFormatException ignored){}}
        });
        speed.addTextChangedListener(new TextWatcher(){
            public void beforeTextChanged(CharSequence x,int st,int count,int after){}
            public void onTextChanged(CharSequence x,int st,int before,int count){}
            public void afterTextChanged(Editable x){try{
                double value=Double.parseDouble(x.toString().trim().replace(',','.'));if(Double.isFinite(value)&&value>=0.1&&value<=1000)
                    getPreferences(MODE_PRIVATE).edit().putString("scanMinimum",Double.toString(value)).apply();
            }catch(NumberFormatException ignored){}}
        });
        LinearLayout timing=box(false),httpsColumn=box(true),speedColumn=box(true);
        EditText https=dpiField(httpsColumn,"HTTPS, с","7",String.valueOf(initial.timeouts.https));https.setInputType(InputType.TYPE_CLASS_NUMBER);https.setTag("scan-dialog-https");
        EditText speedTime=dpiField(speedColumn,"Тайм-аут попытки скорости, с","5",String.valueOf(initial.timeouts.speed));speedTime.setInputType(InputType.TYPE_CLASS_NUMBER);speedTime.setTag("scan-dialog-speed-time");
        timing.addView(httpsColumn,new LinearLayout.LayoutParams(0,-2,1));
        LinearLayout.LayoutParams speedColumnParams=new LinearLayout.LayoutParams(0,-2,1);speedColumnParams.setMarginStart(dp(8));timing.addView(speedColumn,speedColumnParams);
        wrap.addView(timing,-1,-2);
        CheckBox tun=new CheckBox(this);tun.setText("Проверять через системный VPN (TUN)");tun.setChecked(initial.tun);wrap.addView(tun);
        CheckBox delete=new CheckBox(this);delete.setText("Удалять не прошедшие проверку сразу");delete.setChecked(initial.delete);wrap.addView(delete);
        return new SettingsPage<>("Проверка","Сначала HTTPS-задержка, затем скорость. Без TUN используется локальный прокси ядра. Для каждого ядра: до трёх попыток измерения скорости, каждая с указанным тайм-аутом. Если выбранное ядро не поддерживает профиль, проверяется другое доступное ядро. При включённом удалении неподходящие серверы перемещаются в резервную копию. Если HTTPS прошёл, но скорость не измерена, сервер сохраняется как рабочий со скоростью —. Удалённые профили можно вернуть из резервной копии. Сохранение настроек не запускает проверку.",wrap,
            ()->new ScanOptions(Double.parseDouble(speed.getText().toString().trim().replace(',','.')),Long.parseLong(ping.getText().toString().trim()),tun.isChecked(),delete.isChecked(),new ScanTimeouts(Integer.parseInt(https.getText().toString().trim()),Integer.parseInt(speedTime.getText().toString().trim()))));
    }
    private SettingsPage<RecoverySettings> recoveryPage(SettingsRepository repo) {
        RecoverySettings initial=repo.recovery();
        LinearLayout wrap=box(true);
        CheckBox enable=new CheckBox(this);enable.setText("Автопереподключение");enable.setChecked(initial.enabled);enable.setTag("settings-recovery-enabled");wrap.addView(enable);
        wrap.addView(text("Резервный сервер",14,INK,false));
        java.util.List<String> names=new java.util.ArrayList<>(),ids=new java.util.ArrayList<>();
        names.add("Без резервного сервера");ids.add("");
        for(int i=0;i<app.profiles.size();i++){
            Profile profile=app.profiles.get(i);
            names.add("#"+(i+1)+" · "+ProfileList.displayName(profile));ids.add(ProfileList.identity(profile));
        }
        Spinner backup=new Spinner(this);backup.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,names));
        backup.setSelection(Math.max(0,ids.indexOf(initial.backupId)));backup.setTag("settings-recovery-backup");wrap.addView(backup,-1,-2);
        wrap.addView(text("Попытки восстановить текущий сервер (1–3)",14,INK,false));
        EditText retries=field("2");retries.setInputType(InputType.TYPE_CLASS_NUMBER);retries.setText(String.valueOf(initial.retries));retries.setTag("settings-recovery-retries");wrap.addView(retries,-1,-2);
        CheckBox handover=new CheckBox(this);handover.setText("Восстановление при потере исходной сети");handover.setChecked(initial.monitorHandover);wrap.addView(handover);
        wrap.addView(text("Интервал проверки подключения",14,INK,false));
        int[] intervals={15,30,60,120};
        Spinner interval=new Spinner(this);interval.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,new String[]{"15 секунд","30 секунд","60 секунд","120 секунд"}));
        for(int i=0;i<intervals.length;i++)if(intervals[i]==initial.healthSeconds)interval.setSelection(i);
        wrap.addView(interval,-1,-2);
        java.util.function.Consumer<Boolean> recoveryVisibility=on->{fieldVisible(backup,on);fieldVisible(retries,on);handover.setVisibility(on?View.VISIBLE:View.GONE);fieldVisible(interval,on);};
        recoveryVisibility.accept(initial.enabled);
        enable.setOnCheckedChangeListener((v,on)->recoveryVisibility.accept(on));
        Button systemVpn=button("Android Always-on / Kill Switch",BLUE,PANEL);
        systemVpn.setOnClickListener(v->openVpnSettings());wrap.addView(systemVpn,-1,-2);
        TextView note=text("Сначала успешно подключите сервер. В настройках Android включите постоянный VPN и «Блокировать подключения без VPN». Android блокирует выход вне TUN при остановке. Исключённые приложения теряют сеть; явные правила DIRECT внутри ядра по-прежнему работают напрямую. Это не защита системных исключений Android или раздачи LAN. Без системной блокировки при восстановлении возможен прямой трафик. При выключенном экране или системной экономии заряда интервал проверки не менее 3 минут; потеря сети и остановка ядра обрабатываются сразу.",14,MUTED,false);
        note.setSingleLine(false);wrap.addView(note);
        return new SettingsPage<>("Стабильность","Автопереподключение выключено по умолчанию. Две последовательные ошибки HTTPS, остановка ядра или потеря исходной сети запускают восстановление. Ожидание сети ограничено 30 секундами; задержки повторных попыток 1/2/4 секунды. После ограниченного числа попыток текущего сервера проверяется выбранный резерв. Если исходное подключение не удалось, резерв проверяется сразу. Удалённый или совпадающий сервер не используется. При смене сервера TUN и ядро перезапускаются. Защита от прямого выхода обеспечивается только системным режимом блокировки Android. Always-on восстанавливает последний подтверждённый профиль, а не выделенную строку. Управляйте отключением Always-on в настройках Android.",wrap,
            ()->new RecoverySettings(enable.isChecked(),ids.get(backup.getSelectedItemPosition()),Integer.parseInt(retries.getText().toString().trim()),intervals[interval.getSelectedItemPosition()],handover.isChecked()));
    }
    private SettingsPage<BalanceSettings> balancePage(SettingsRepository repo) {
        BalanceSettings initial=repo.balance();
        LinearLayout wrap=box(true);
        wrap.addView(text("Стратегия автовыбора",16,INK,true));
        Spinner mode=new Spinner(this);mode.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,
            new String[]{"Минимальная задержка","Максимальная скорость","По очереди (Round Robin)"}));
        mode.setSelection(initial.mode.ordinal());mode.setTag("settings-balance-mode");wrap.addView(mode,-1,-2);
        wrap.addView(text("Максимум проверяемых серверов (1–5)",14,INK,false));
        EditText attempts=field("3");attempts.setInputType(InputType.TYPE_CLASS_NUMBER);attempts.setText(String.valueOf(initial.attempts));
        attempts.setTag("settings-balance-attempts");wrap.addView(attempts,-1,-2);
        wrap.addView(text("После массовой проверки нажмите «Автовыбор сервера». Ручной выбор не изменяется.",14,MUTED,false));
        return new SettingsPage<>("Балансировка","Автовыбор работает только с серверами, прошедшими массовую проверку в текущем сеансе приложения. Задержка и скорость берутся из этой проверки. По очереди начинает со следующего сервера после выбранного. Каждый кандидат заново проходит HTTPS-проверку и проверку TUN. При неудаче проверяется следующий, до указанного лимита. Одновременно работает один VPN, распределения отдельных потоков и суммирования пропускной способности нет. Ручное подключение и резервный сервер работают по прежним правилам.",wrap,
            ()->new BalanceSettings(BalanceSettings.Mode.values()[mode.getSelectedItemPosition()],Integer.parseInt(attempts.getText().toString().trim())));
    }
    private SettingsPage<ChainSettings> chainPage(SettingsRepository repo) {
        ChainSettings initial=repo.chain();
        List<String> ids=new ArrayList<>(initial.entryIds);
        for(Profile profile:app.profiles)if(NodeType.of(profile)==NodeType.RELAY)ids.remove(ProfileList.identity(profile));
        java.util.Map<String,Profile> pool=new java.util.LinkedHashMap<>();
        for(Profile profile:app.profiles)if(ChainSettings.eligibleEntry(profile))pool.put(ProfileList.identity(profile),profile);
        LinearLayout wrap=box(true),rows=box(true);
        CheckBox enabled=new CheckBox(this);enabled.setText("Использовать цепочку");palette.check(enabled);enabled.setChecked(initial.enabled&&!ids.isEmpty());
        formAdd(wrap,enabled,0,8);
        formAdd(wrap,routeNote("Устройство → выбранные серверы по порядку → конечный VPN → Интернет"),0,8);
        wrap.addView(rows,-1,-2);
        Runnable draw=new Runnable(){public void run(){
            rows.removeAllViews();
            for(int i=0;i<ids.size();i++){
                final int index=i;String id=ids.get(i);Profile profile=pool.get(id);
                LinearLayout item=box(false);item.setBackground(shape(PANEL,14,EDGE));
                Button drag=button("☰",MUTED,PANEL);drag.setContentDescription("Переместить сервер");item.addView(drag,dp(40),dp(48));
                TextView label=text((i+1)+". "+(profile==null?"Сервер отсутствует":ProfileList.displayName(profile)+" · "+ProfileList.connectionLabel(profile)),14,INK,false);flex(item,label);
                Button up=button("↑",INK,PANEL),down=button("↓",INK,PANEL),remove=button("×",INK,PANEL);
                for(Button b:new Button[]{up,down,remove}){b.setPadding(0,0,0,0);item.addView(b,dp(36),dp(48));}
                boolean relayFirst=!ids.isEmpty()&&pool.get(ids.get(0))!=null&&NodeType.of(pool.get(ids.get(0)))==NodeType.RELAY;
                up.setEnabled(index>0&&(!relayFirst||index>1));down.setEnabled(index+1<ids.size()&&(!relayFirst||index>0));
                up.setOnClickListener(v->{java.util.Collections.swap(ids,index,index-1);run();});
                down.setOnClickListener(v->{java.util.Collections.swap(ids,index,index+1);run();});
                remove.setOnClickListener(v->{ids.remove(id);run();});
                drag.setOnLongClickListener(v->v.startDragAndDrop(android.content.ClipData.newPlainText("chain",""),new View.DragShadowBuilder(item),id,0));
                item.setOnDragListener((v,e)->{
                    if(!(e.getLocalState() instanceof String)||!ids.contains(e.getLocalState()))return false;
                    switch(e.getAction()){
                        case DragEvent.ACTION_DRAG_STARTED:return true;
                        case DragEvent.ACTION_DRAG_ENTERED:v.setAlpha(.65f);return true;
                        case DragEvent.ACTION_DRAG_EXITED:case DragEvent.ACTION_DRAG_ENDED:v.setAlpha(1f);return true;
                        case DragEvent.ACTION_DROP:v.setAlpha(1f);String moved=(String)e.getLocalState();
                            if(relayFirst&&(index==0||ids.indexOf(moved)==0)){importNotice("Relay остаётся первым узлом");return true;}
                            ids.remove(moved);ids.add(Math.min(index,ids.size()),moved);rows.post(this);return true;
                        default:return true;
                    }
                });
                formAdd(rows,item,0,8);
            }
            addWithPicker(rows,"+ Добавить прокси",()->showManualProxy(profile->{
                String id=ProfileList.identity(profile);
                if(ids.contains(id)){importNotice("Этот прокси уже в цепочке");return;}
                pool.put(id,profile);ids.add(id);run();
            }),()->chooseChainSubscription(ids,pool,this),4,8);
        }};
        rows.setVisibility(enabled.isChecked()?View.VISIBLE:View.GONE);
        enabled.setOnCheckedChangeListener((v,checked)->rows.setVisibility(checked?View.VISIBLE:View.GONE));
        draw.run();
        return new SettingsPage<>("Цепочки","TCP: VPN и прокси из подписок. Relays и DNS настраиваются отдельно. QUIC/UDP не поддерживаются в цепочках.",wrap,
            ()->{List<Profile> selected=new ArrayList<>();for(String id:ids){Profile node=pool.get(id);if(node!=null)selected.add(node);}
                if(enabled.isChecked())ChainSettings.validateOrder(selected);
                return new ChainSettings(enabled.isChecked(),ids);});
    }
    private void chooseChainSubscription(List<String> ids,java.util.Map<String,Profile> pool,Runnable redraw){
        try{
            List<SubscriptionSources.Entry> entries=app.subscriptionSources();
            List<String> labels=new ArrayList<>();
            List<NodeType> types=new ArrayList<>();
            List<SubscriptionSources.Entry> sources=new ArrayList<>();
            for(NodeType type:new NodeType[]{NodeType.VPN}){
                labels.add(type.allLabel);types.add(type);sources.add(null);
                for(SubscriptionSources.Entry entry:entries)if(entry.type==type){
                    labels.add(entry.title+" · "+type.label);types.add(type);sources.add(entry);
                }
            }
            new AlertDialog.Builder(this).setTitle("Выберите подписку")
                .setItems(labels.toArray(new String[0]),(d,i)->{
                    try{
                        SubscriptionSources.Entry source=sources.get(i);
                        java.util.Set<String> members=source==null?SubscriptionSources.currentMembers(entries):source.members;
                        List<Profile> candidates=SubscriptionSources.presentProfiles(app.profiles,members);
                        candidates.removeIf(profile->NodeType.category(profile)!=types.get(i)||!ChainSettings.eligibleEntry(profile)||ids.contains(ProfileList.identity(profile)));
                        showChainServerSearch(labels.get(i),candidates,ids,pool,redraw);
                    }catch(RuntimeException invalid){importNotice("Не удалось открыть серверы подписки");}
                }).setNegativeButton("Отмена",null).show();
        }catch(RuntimeException invalid){importNotice("Не удалось открыть подписки");}
    }
    private void showChainServerSearch(String title,List<Profile> candidates,List<String> ids,java.util.Map<String,Profile> pool,Runnable redraw){
        showServerSearch(title,candidates,()->chooseChainSubscription(ids,pool,redraw),profile->{
            String id=ProfileList.identity(profile);
            if(!ids.contains(id)){
                if(!ChainSettings.eligibleEntry(profile))return;
                ids.add(id);
                pool.put(id,profile);redraw.run();
            }
        });
    }
    private void showServerSearch(String title,List<Profile> candidates,Runnable chooseSubscription,java.util.function.Consumer<Profile> select){
        LinearLayout panel=box(true);panel.setPadding(dp(16),dp(8),dp(16),dp(8));
        EditText search=new EditText(this);search.setSingleLine(true);search.setHint("Поиск серверов");
        search.setInputType(InputType.TYPE_CLASS_TEXT);search.setTextColor(INK);search.setHintTextColor(MUTED);
        formAdd(panel,search,0,8);
        ListView list=new ListView(this);
        int listHeight=Math.min(dp(360),Math.max(dp(120),getResources().getDisplayMetrics().heightPixels/3));
        panel.addView(list,-1,listHeight);
        TextView empty=text("Нет совместимых серверов",14,MUTED,false);empty.setSingleLine(false);
        formAdd(panel,empty,4,4);list.setEmptyView(empty);
        List<Profile> visible=new ArrayList<>();
        List<String> labels=new ArrayList<>(),keys=new ArrayList<>(),titles=new ArrayList<>();
        for(Profile profile:candidates){
            String name=ProfileList.displayName(profile),endpoint=ProfileList.endpointGroup(profile);
            String label=name+" · "+ProfileList.connectionLabel(profile)+(endpoint.isEmpty()?"":"\n"+endpoint);
            titles.add(label);keys.add((name+" "+endpoint+" "+profile.protocol+" "+ProfileList.connectionLabel(profile)).toLowerCase(Locale.ROOT));
        }
        ArrayAdapter<String> choices=new ArrayAdapter<>(this,android.R.layout.simple_list_item_1,labels);list.setAdapter(choices);
        Runnable update=()->{
            String query=search.getText().toString().trim().toLowerCase(Locale.ROOT);
            visible.clear();labels.clear();
            for(int i=0;i<candidates.size();i++)if(keys.get(i).contains(query)){
                visible.add(candidates.get(i));labels.add(titles.get(i));
            }
            empty.setText(query.isEmpty()?"Нет совместимых серверов":"Ничего не найдено");
            choices.notifyDataSetChanged();
        };
        search.addTextChangedListener(new TextWatcher(){
            public void beforeTextChanged(CharSequence s,int start,int count,int after){}
            public void onTextChanged(CharSequence s,int start,int before,int count){update.run();}
            public void afterTextChanged(Editable s){}
        });
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle(title).setView(panel)
            .setNeutralButton("Подписки",(d,w)->chooseSubscription.run())
            .setNegativeButton("Отмена",null).create();
        list.setOnItemClickListener((parent,v,position,itemId)->{
            if(position<0||position>=visible.size())return;
            Profile profile=visible.get(position);
            dialog.dismiss();
            try{select.accept(profile);}catch(RuntimeException invalid){importNotice("Не удалось выбрать сервер");}
        });
        update.run();panel.setFocusableInTouchMode(true);panel.requestFocus();dialog.show();
        if(dialog.getWindow()!=null)dialog.getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE|WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN);
    }
    android.app.Dialog showSettings(int selected) {return showSettings(selected,activeSettingsScope());}
    private android.app.Dialog showSettings(int selected,boolean whitelist) {return showSettings(selected,whitelist?SettingsRepository.Scope.WHITELIST:SettingsRepository.Scope.VPN);}
    private android.app.Dialog showSettings(int selected,SettingsRepository.Scope scope) {
        if(app.importing){importNotice("Дождитесь импорта");return null;}
        SettingsRepository repo=new SettingsRepository(this,scope);
        SettingsPage<GeneralOptions> general=enginePage();
        java.util.List<SettingsPage<?>> pages=new java.util.ArrayList<>();
        pages.add(general);
        final SettingsPage<ConnectionSettings> connection=BuildConfig.SINGLE_APK_TUN?connectionPage(repo):null;
        final SettingsPage<DnsSettings> dns=BuildConfig.SINGLE_APK_TUN?dnsPage(repo):null;
        if(connection!=null){pages.add(connection);pages.add(dns);}
        final SettingsPage<RecoverySettings> recovery=BuildConfig.SINGLE_APK_TUN?recoveryPage(repo):null;
        if(recovery!=null)pages.add(recovery);
        final SettingsPage<BalanceSettings> balance=BuildConfig.SINGLE_APK_TUN?balancePage(repo):null;
        if(balance!=null)pages.add(balance);
        final SettingsPage<ChainSettings> chain=BuildConfig.SINGLE_APK_TUN?chainPage(repo):null;
        if(chain!=null)pages.add(chain);
        return settingsDialog(pages,selected>=3?selected-1:selected,()->{
            // Parse and cross-validate every draft before persisting anything.
            GeneralOptions generalValue=general.read.get();
            String engine=generalValue.engine;
            if(connection!=null) {
                ConnectionSettings c=connection.read.get();
                RoutingSettings r=repo.routing();
                DnsSettings n=dns.read.get();
                n.validate(r);c.validateDns(n);
                if(EngineManager.XRAY.equals(engine)&&!n.supports(true))
                    throw new IllegalArgumentException("DNS: выберите sing-box или Оба для FakeDNS");
                repo.saveAll(c,r,n,recovery.read.get(),balance.read.get(),chain.read.get());
            }
            app.engines.mode(engine);
            repo.saveAutoMeasureSpeed(generalValue.autoSpeed);
        },scopeTitle(scope),()->true);
    }
    android.app.Dialog showConnection(){return showSettings(1);}
    android.app.Dialog showRouting(){
        if(!routingEditable())return null;
        SettingsRepository repo=new SettingsRepository(this);
        SettingsPage<RoutingSettings> page=routingPage(repo);
        return settingsDialog(Collections.singletonList(page),0,()->repo.saveRouting(page.read.get()));
    }
    android.app.Dialog showDns(){return showSettings(3);}

    /** Scroll only the form; header and actions stay outside it, above the IME. */
    private android.app.Dialog settingsDialog(java.util.List<SettingsPage<?>> pages,int initial,Runnable save){
        return settingsDialog(pages,initial,save,"Настройки",()->true);
    }
    private android.app.Dialog settingsDialog(java.util.List<SettingsPage<?>> pages,int initial,Runnable save,String title,java.util.function.BooleanSupplier reconnect) {
        return settingsDialog(pages,initial,save,title,reconnect,this::reconnectMode);
    }
    private android.app.Dialog settingsDialog(java.util.List<SettingsPage<?>> pages,int initial,Runnable save,String title,java.util.function.BooleanSupplier reconnect,Runnable restart) {
        android.app.Dialog d=new android.app.Dialog(this,palette.theme());
        d.setOwnerActivity(this);
        LinearLayout root=box(true);
        root.setBackgroundColor(BG);
        root.setFocusableInTouchMode(true);
        LinearLayout header=box(false);
        header.setPadding(dp(16),dp(8),dp(12),dp(8));
        TextView heading=text(title,22,INK,true);
        flex(header,heading);
        Button question=button("?",BLUE,PANEL);
        question.setContentDescription("Справка по вкладке");
        question.setTag("settings-help");
        header.addView(question,dp(48),dp(48));
        final int[] selected={Math.max(0,Math.min(initial,pages.size()-1))};
        question.setOnClickListener(v->new AlertDialog.Builder(this)
            .setTitle(pages.get(selected[0]).title+" — справка").setMessage(pages.get(selected[0]).help)
            .setPositiveButton("Закрыть",null).show());
        root.addView(header,-1,-2);
        TextView sectionTitle=text("",19,INK,true);sectionTitle.setSingleLine(false);sectionTitle.setPadding(dp(16),dp(12),dp(16),dp(12));sectionTitle.setBackground(brandGradient(SELECTED,palette.top,18,true));
        LinearLayout.LayoutParams sectionParams=new LinearLayout.LayoutParams(-1,-2);sectionParams.setMargins(dp(16),0,dp(16),dp(8));root.addView(sectionTitle,sectionParams);
        HorizontalScrollView tabs=new HorizontalScrollView(this);
        tabs.setTag("settings-tabs");tabs.setHorizontalScrollBarEnabled(false);
        LinearLayout tabRow=box(false);tabRow.setPadding(dp(16),dp(4),dp(16),dp(8));
        tabs.addView(tabRow,new HorizontalScrollView.LayoutParams(-2,-2));
        root.addView(tabs,-1,-2);
        Button[] choices=new Button[pages.size()];
        int[] offsets=new int[pages.size()];
        ScrollView scroll=new ScrollView(this);
        scroll.setTag("settings-scroll");
        scroll.setFillViewport(true);
        for(SettingsPage<?> page:pages) styleSettingsForm(page.form); 
        java.util.function.IntConsumer select=index->{
            if(scroll.getChildCount()>0) {
                offsets[selected[0]]=scroll.getScrollY();
                scroll.removeAllViews();
            }
            selected[0]=index;
            root.requestFocus();
            LinearLayout form=pages.get(index).form;
            scroll.addView(form,new ScrollView.LayoutParams(-1,-2));
            scroll.post(()->{if(selected[0]==index)scroll.scrollTo(0,offsets[index]);});
            for(int i=0;i<choices.length;i++) {
                Button b=choices[i];boolean active=i==index;
                b.setTextColor(active?palette.onAccent:BLUE);b.setSelected(active);
                b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x405588aa),shape(active?MINT:PANEL,14,0),null));
            }
            sectionTitle.setText(pages.get(index).title);
            question.setContentDescription("Справка: "+pages.get(index).title);
            tabs.post(()->{if(selected[0]==index)tabs.smoothScrollTo(Math.max(0,choices[index].getLeft()-dp(16)),0);});
        };
        for(int i=0;i<pages.size();i++){
            final int index=i;
            Button tab=button(pages.get(i).title,BLUE,PANEL);
            tab.setTag("settings-tab-"+i);
            LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-2,dp(44));lp.rightMargin=dp(8);
            tabRow.addView(tab,lp);choices[i]=tab;
            tab.setOnClickListener(v->{
                View focused=d.getCurrentFocus();
                if(focused!=null)getSystemService(android.view.inputmethod.InputMethodManager.class).hideSoftInputFromWindow(focused.getWindowToken(),0);
                select.accept(index);
            });
        }
        select.accept(selected[0]);
        root.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        LinearLayout footer=box(false);
        footer.setTag("settings-footer");
        footer.setBackgroundColor(BG);
        footer.setPadding(dp(16),dp(8),dp(16),dp(8));
        Button cancel=button("Отмена",INK,PANEL);
        cancel.setTag("settings-cancel");
        flex(footer,cancel);
        footer.addView(new Space(this),dp(8),1);
        Button apply=button("Сохранить",palette.onAccent,MINT);
        apply.setTag("settings-save");
        flex(footer,apply);
        root.addView(footer,-1,-2);
        cancel.setOnClickListener(v->d.dismiss());
        apply.setOnClickListener(v->{
            if(!canChangeMode()){
                importNotice("Настройки доступны для просмотра. Завершите текущую проверку или остановите системный VPN перед сохранением.");
                return;
            }
            try {
                save.run();
                d.dismiss();
                refreshModeSettings();if(reconnect.getAsBoolean()&&modeReconnectPending())restart.run();else app.refresh();
                importNotice("Настройки сохранены");
            } catch(Exception e) {
                importNotice("Настройки не сохранены: "+e.getMessage());
            }
        });
        d.setContentView(root);
        Window window=d.getWindow();
        if(window!=null) {
            window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE
                |WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN);
            if(Build.VERSION.SDK_INT>=30) {
                window.setDecorFitsSystemWindows(false);
                root.setOnApplyWindowInsetsListener((v,insets)->{
                    android.graphics.Insets bars=insets.getInsets(WindowInsets.Type.systemBars()|WindowInsets.Type.displayCutout());
                    android.graphics.Insets ime=insets.getInsets(WindowInsets.Type.ime());
                    v.setPadding(bars.left,bars.top,bars.right,Math.max(bars.bottom,ime.bottom));
                    return insets;
                });
            }
        }
        d.show();
        if(window!=null) window.setLayout(-1,-1);
        root.requestFocus();
        root.requestApplyInsets();
        return d;
    }

    private void fieldVisible(View field,boolean visible){
        field.setVisibility(visible?View.VISIBLE:View.GONE);
        if(field.getParent() instanceof LinearLayout){
            LinearLayout parent=(LinearLayout)field.getParent();int index=parent.indexOfChild(field);
            if(index>0){View label=parent.getChildAt(index-1);if(label instanceof TextView&&!(label instanceof EditText)&&!(label instanceof Button)&&!(label instanceof CompoundButton))label.setVisibility(field.getVisibility());}
        }
    }

    private void styleSettingsForm(LinearLayout content) {
        content.setPadding(dp(16),dp(12),dp(16),dp(24));styleForm(content);
    }
    private void styleForm(LinearLayout content){
        boolean vertical=content.getOrientation()==LinearLayout.VERTICAL;
        for(int i=0;i<content.getChildCount();i++){
            View child=content.getChildAt(i);
            if(vertical&&child.getLayoutParams() instanceof LinearLayout.LayoutParams){
                LinearLayout.LayoutParams lp=(LinearLayout.LayoutParams)child.getLayoutParams();
                if(lp.bottomMargin==0&&!(child instanceof Space)){
                    View next=i+1<content.getChildCount()?content.getChildAt(i+1):null;
                    boolean label=child instanceof TextView&&!(child instanceof EditText)&&!(child instanceof Button)&&!(child instanceof CompoundButton);
                    lp.bottomMargin=dp(label&&(next instanceof EditText||next instanceof Spinner)?4:8);
                    child.setLayoutParams(lp);
                }
            }
            if(child instanceof Spinner){
                child.setMinimumHeight(dp(48));child.setBackground(shape(PANEL,14,EDGE));child.setPadding(dp(12),dp(8),dp(12),dp(8));
            }else if(child instanceof CheckBox){
                CheckBox check=(CheckBox)child;check.setMinimumHeight(dp(48));check.setPadding(dp(4),dp(4),dp(8),dp(4));
                check.setTextColor(INK);check.setButtonTintList(new ColorStateList(new int[][]{new int[]{android.R.attr.state_checked},new int[]{}},new int[]{MINT,MUTED}));
            }else if(child instanceof TextView&&!(child instanceof EditText)&&!(child instanceof Button)&&!(child instanceof CompoundButton)){
                TextView label=(TextView)child;label.setSingleLine(false);label.setMaxLines(Integer.MAX_VALUE);label.setEllipsize(null);
            }else if(child instanceof LinearLayout)styleForm((LinearLayout)child);
        }
    }

    private SettingsPage<ConnectionSettings> connectionPage(SettingsRepository repo) {return connectionPage(repo,"all");}
    private SettingsPage<ConnectionSettings> connectionPage(SettingsRepository repo,String section) {
        ConnectionSettings initial;
        try {initial=repo.connection();} catch(IllegalArgumentException bad) {initial=ConnectionSettings.defaults();}
        LinearLayout wrap=box(true);
        boolean localOnly=false;
        wrap.addView(routeNote("Параметры соединения с VPN-сервером применяются только к совместимому исходящему транспорту. HEV использует MTU, IP и UDP."));
        wrap.addView(text("MTU системного TUN (1280–1500 байт)",14,INK,false));
        EditText mtu=field("1500");mtu.setInputType(InputType.TYPE_CLASS_NUMBER);mtu.setText(String.valueOf(initial.mtu));mtu.setTag("settings-mtu");wrap.addView(mtu,-1,-2);
        int vpnOptionsStart=wrap.getChildCount();
        wrap.addView(text("Бюджет HTTPS-проверки одного ядра, секунды (6–60)",14,INK,false));
        EditText timeout=field("18");timeout.setInputType(InputType.TYPE_CLASS_NUMBER);timeout.setText(String.valueOf(initial.probeSeconds));wrap.addView(timeout,-1,-2);
        CheckBox sniff=new CheckBox(this);sniff.setText("Sniffing · распознавать домен для маршрутизации");sniff.setChecked(initial.sniff);wrap.addView(sniff);
        int tcpStart=wrap.getChildCount();
        wrap.addView(text("TCP · параметры транспорта",16,INK,true));
        CheckBox keepAlive=new CheckBox(this);keepAlive.setText("Настраиваемый TCP Keep Alive");keepAlive.setChecked(initial.keepAlive);wrap.addView(keepAlive);
        wrap.addView(text("Время простоя, сек. (5–3600)",14,INK,false));
        EditText idle=field("60");idle.setInputType(InputType.TYPE_CLASS_NUMBER);idle.setText(String.valueOf(initial.keepIdle));wrap.addView(idle,-1,-2);
        wrap.addView(text("Интервал Keep Alive, сек. (1–300)",14,INK,false));
        EditText interval=field("15");interval.setInputType(InputType.TYPE_CLASS_NUMBER);interval.setText(String.valueOf(initial.keepInterval));wrap.addView(interval,-1,-2);
        fieldVisible(idle,initial.keepAlive);fieldVisible(interval,initial.keepAlive);
        keepAlive.setOnCheckedChangeListener((v,on)->{fieldVisible(idle,on);fieldVisible(interval,on);});
        CheckBox tfo=new CheckBox(this);tfo.setText("TCP Fast Open (эксперимент)");tfo.setChecked(initial.tfo);wrap.addView(tfo);
        int muxIndex=wrap.getChildCount();
        CheckBox mux=new CheckBox(this);mux.setText("Mux (VLESS / VMess без Vision)");mux.setChecked(initial.mux);wrap.addView(mux);
        int fragmentStart=wrap.getChildCount();
        wrap.addView(text("Маскировка · пресеты",16,INK,true));
        Button presets=button("Выбрать пресет",BLUE,PANEL);presets.setTag("settings-dpi-presets");wrap.addView(presets,-1,-2);
        CheckBox fragment=new CheckBox(this);fragment.setText("TLS Fragmentation · TLS ClientHello");fragment.setChecked(initial.fragment);wrap.addView(fragment);
        wrap.addView(routeNote("Пакеты фрагментации (Xray)"));
        Spinner fragmentType=new Spinner(this);
        fragmentType.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,new String[]{"TLS ClientHello","Все","Диапазон"}));
        fragmentType.setSelection("tlshello".equals(initial.fragmentPackets)?0:"all".equals(initial.fragmentPackets)?1:2);wrap.addView(fragmentType);
        EditText fragmentPackets=dpiField(wrap,"Диапазон пакетов","1-3",initial.fragmentPackets.matches("[0-9].*")?initial.fragmentPackets:"1-3");
        fieldVisible(fragmentPackets,initial.fragment&&fragmentType.getSelectedItemPosition()==2);
        fragmentType.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener(){
            public void onItemSelected(android.widget.AdapterView<?> p,View v,int i,long id){fieldVisible(fragmentPackets,!localOnly&&fragment.isChecked()&&i==2);}
            public void onNothingSelected(android.widget.AdapterView<?> p){}
        });
        EditText fragmentLength=dpiField(wrap,"Размер фрагмента (байты, Xray)","100-200",initial.fragmentLength);
        EditText fragmentInterval=dpiField(wrap,"Интервал фрагмента (мс, Xray)","0",initial.fragmentInterval);
        int noiseStart=wrap.getChildCount();
        CheckBox noise=new CheckBox(this);noise.setText("UDP Noise · Hysteria2 / mKCP (Xray)");noise.setChecked(initial.noise);wrap.addView(noise);
        EditText noiseLength=dpiField(wrap,"Размер Noise (байты)","32-64",initial.noiseLength);
        EditText noiseDelay=dpiField(wrap,"Интервал Noise (мс)","0",initial.noiseDelay);
        Runnable fragmentVisibility=()->{
            boolean on=fragment.isChecked();fieldVisible(fragmentType,on);
            fieldVisible(fragmentPackets,on&&fragmentType.getSelectedItemPosition()==2);
            fieldVisible(fragmentLength,on);fieldVisible(fragmentInterval,on);
        };
        fragmentVisibility.run();fragment.setOnCheckedChangeListener((v,on)->fragmentVisibility.run());
        fieldVisible(noiseLength,initial.noise);fieldVisible(noiseDelay,initial.noise);
        noise.setOnCheckedChangeListener((v,on)->{fieldVisible(noiseLength,on);fieldVisible(noiseDelay,on);});
        presets.setOnClickListener(v->new AlertDialog.Builder(this).setTitle("Пресеты маскировки")
            .setItems(new String[]{"Исходный профиль · без дополнительных параметров","TLS Fragmentation · обычный TLS","UDP Noise · Xray Hysteria2 / mKCP"},(d,which)->{
                // Presets are complete selections of additional outbound options, not additive toggles.
                keepAlive.setChecked(false);tfo.setChecked(false);mux.setChecked(false);
                fragment.setChecked(which==1);noise.setChecked(which==2);
                fragmentType.setSelection(0);fragmentLength.setText(DpiOptions.LENGTH);fragmentInterval.setText(DpiOptions.INTERVAL);
                noiseLength.setText(DpiOptions.NOISE_LENGTH);noiseDelay.setText(DpiOptions.NOISE_DELAY);
                if(which==2){
                    importNotice("UDP Noise: требуется Xray и совместимый UDP-транспорт");
                }else if(which==1){
                    importNotice("Фрагментация: обычный TLS; REALITY настраивается в профиле");
                }else{
                    importNotice("Дополнительные TCP, Mux и маскировка выключены");
                }
            }).setNegativeButton("Отмена",null).show());
        wrap.addView(text("Пресет заменяет дополнительные параметры TCP, Mux и маскировки; примените через «Сохранить». Keep Alive и Fast Open не являются маскировкой. REALITY, ECH, XHTTP и Salamander из профиля сервера сохраняются.",12,MUTED,false));
        int tlsStart=wrap.getChildCount();
        wrap.addView(text("ECH · TLS",16,INK,true));
        Spinner echMode=new Spinner(this);echMode.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,new String[]{"По параметрам сервера","Выключен","Автоматический","Статический из профиля"}));echMode.setSelection(initial.echMode.ordinal());echMode.setTag("settings-ech-mode");wrap.addView(echMode);
        EditText echDoh=dpiField(wrap,"DNS для Auto ECH (DoH)","https://1.1.1.1/dns-query",initial.echDoh);echDoh.setTag("settings-ech-doh");
        fieldVisible(echDoh,echMode.getSelectedItemPosition()==2);
        echMode.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener(){
            public void onItemSelected(AdapterView<?> parent,View view,int position,long id){fieldVisible(echDoh,!localOnly&&position==2);}
            public void onNothingSelected(AdapterView<?> parent){}
        });
        wrap.addView(text("Auto ECH запрашивает HTTPS-запись через отдельный DoH до запуска VPN. Статический режим требует ECHConfigList из профиля. Обычные TLS-соединения без ECH не используются как резерв при ошибке ECH. Настройка не подтверждает, что ECH принят сервером.",12,MUTED,false));
        if(localOnly)for(int i=vpnOptionsStart;i<wrap.getChildCount();i++)wrap.getChildAt(i).setVisibility(View.GONE);
        int ipStart=wrap.getChildCount();
        wrap.addView(text("IP-протокол трафика в TUN",14,INK,false));
        Spinner ip=new Spinner(this);ip.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,
            new String[]{"IPv4 + IPv6","Только IPv4","Только IPv6"}));ip.setSelection(initial.ipMode.ordinal());wrap.addView(ip);
        CheckBox udp=new CheckBox(this);udp.setText("Разрешить UDP-трафик (кроме служебного DNS)");udp.setChecked(initial.allowUdp);wrap.addView(udp);
        CheckBox visionUdp443=new CheckBox(this);visionUdp443.setText("Xray Vision: разрешить UDP 443");visionUdp443.setChecked(initial.visionUdp443);visionUdp443.setVisibility(initial.allowUdp?View.VISIBLE:View.GONE);visionUdp443.setTag("settings-vision-udp443");wrap.addView(visionUdp443);if(localOnly)visionUdp443.setVisibility(View.GONE);udp.setOnCheckedChangeListener((v,on)->visionUdp443.setVisibility(!localOnly&&on?View.VISIBLE:View.GONE));
        if(!"all".equals(section)){
            for(int i=wrap.getChildCount()-1;i>=0;i--){
                boolean show="network".equals(section)?i<tcpStart||i==muxIndex||i>=ipStart:
                    "tcp".equals(section)?i>=tcpStart&&i<muxIndex:
                    "fragment".equals(section)?i>=fragmentStart&&i<noiseStart:
                    "noise".equals(section)?i>=noiseStart&&i<tlsStart-1:
                    i>=tlsStart&&i<ipStart;
                if(!show)wrap.removeViewAt(i);
            }

        }
        return new SettingsPage<>("Транспорт",
            "MTU — максимальный размер пакета TUN. По умолчанию 1500 байт, при проблемах можно уменьшить до 1280. Это не MTU WireGuard-сервера.\n\nБюджет HTTPS-проверки — время предварительного теста одного ядра. Не ограничивает всю процедуру подключения, запуск TUN и время жизни соединения. Массовая проверка сохраняет прежние параметры.\n\nSniffing распознаёт HTTP/TLS/QUIC. В Xray используется Route Only; при пользовательской маршрутизации распознавание уже включено автоматически. В sing-box добавляется штатное действие sniff. Скрытый домен может остаться нераспознанным.\n\nTCP Keep Alive — проверка простаивающих TCP-соединений. Если выключено, остаются настройки ядра по умолчанию. TCP Fast Open — ускорение установления TCP при поддержке ОС и сервера; не гарантирует ускорение.\n\nMux объединяет потоки, требует совместимого сервера. Xray Mux и sing-box SMUX — разные протоколы. Xray использует 128 потоков согласно ограничениям текущего ядра, sing-box — до 8 потоков на соединение. Vision и остальные протоколы пока не поддерживаются. При несовместимости дополнительных опций приложение предлагает индивидуальное исключение. Массовая проверка сохраняет базовые параметры.\n\nTLS Fragmentation — разбиение ClientHello на TLS-записи: Xray TCP fragment, sing-box record_fragment (TLS/uTLS с SNI). В Xray доступны настраиваемые диапазоны; для REALITY задайте параметры у конкретного сервера; в sing-box только обычный TLS с базовыми параметрами. UDP Noise — дополнительные UDP-датаграммы для Hysteria2 и mKCP в Xray. Настройки из ссылки сервера имеют приоритет над глобальными. Не совместим с TCP-настройками. Оба выключены по умолчанию; действуют при подключении, не в массовой проверке. При несовместимости предлагается подтвердить исключение; проверка TLS и настройки исходного профиля остаются прежними. Эффективность в конкретной сети не гарантируется.\n\nРежим IP блокирует невыбранное семейство внутри TUN. Оба системных маршрута остаются активными; требуется включить DNS с соответствующей IP-стратегией без FakeDNS. UDP можно запретить для приложений в TUN; DNS остаётся на настроенном маршруте. Это не отключает UDP-транспорт самого VPN. Xray Vision: разрешить UDP 443 — клиентский режим xtls-rprx-vision-udp443 для совместимости с QUIC и звонками. Только для VLESS Vision и только если UDP разрешён. Выключение восстанавливает исходное значение flow профиля.",
            wrap,()->new ConnectionSettings(Integer.parseInt(mtu.getText().toString().trim()),Integer.parseInt(timeout.getText().toString().trim()),sniff.isChecked(),
                keepAlive.isChecked(),Integer.parseInt(idle.getText().toString().trim()),Integer.parseInt(interval.getText().toString().trim()),tfo.isChecked(),mux.isChecked(),fragment.isChecked(),noise.isChecked(),ConnectionSettings.IpMode.values()[ip.getSelectedItemPosition()],udp.isChecked(),visionUdp443.isChecked(),
                fragmentType.getSelectedItemPosition()==0?"tlshello":fragmentType.getSelectedItemPosition()==1?"all":fragmentPackets.getText().toString(),fragmentLength.getText().toString(),fragmentInterval.getText().toString(),noiseLength.getText().toString(),noiseDelay.getText().toString(),EchOptions.Mode.values()[echMode.getSelectedItemPosition()],echDoh.getText().toString()));
    }

    private static final DnsSettings.Source[] DNS_CHOICES={DnsSettings.Source.AUTO,DnsSettings.Source.VPN,DnsSettings.Source.CLOUDFLARE,DnsSettings.Source.GOOGLE,DnsSettings.Source.QUAD9,DnsSettings.Source.ADGUARD,DnsSettings.Source.NETWORK,DnsSettings.Source.CUSTOM};
    private static int dnsChoiceIndex(DnsSettings.Source source){
        return Math.max(0,java.util.Arrays.asList(DNS_CHOICES).indexOf(source));
    }
    private static DnsSettings.Source selectedDnsSource(android.widget.Spinner picker){
        return DNS_CHOICES[picker.getSelectedItemPosition()];
    }
    private android.widget.Spinner dnsSourcePicker(LinearLayout wrap,String label,DnsSettings.Source current){
        wrap.addView(routeNote(label));
        android.widget.Spinner picker=new android.widget.Spinner(this);
        picker.setAdapter(new android.widget.ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,
            new String[]{"Авто","DNS VPN","Cloudflare","Google","Quad9","AdGuard","DNS сети","Пользовательский"}));
        picker.setSelection(dnsChoiceIndex(current));palette.field(picker);routeSpace(wrap,picker);return picker;
    }
    private String dnsNodeAddress(Profile profile){
        String raw=profile.raw.split("#",2)[0];
        String scheme=profile.protocol;
        String prefix;
        switch(scheme){
            case "dns":prefix="udp";break;
            case "dns+tcp":prefix="tcp";break;
            case "doh":prefix="https";break;
            case "dot":prefix="tls";break;
            default:throw new IllegalArgumentException("Неподдерживаемый DNS");
        }
        return new DnsSettings.Endpoint(prefix+raw.substring(raw.indexOf(':'))).address();
    }
    private void chooseDnsSubscription(Spinner picker,EditText address){
        try{
            List<SubscriptionSources.Entry> entries=app.subscriptionSources();
            List<String> labels=new ArrayList<>();
            List<SubscriptionSources.Entry> sources=new ArrayList<>();
            labels.add(NodeType.DNS.allLabel);sources.add(null);
            for(SubscriptionSources.Entry e:entries)if(e.type==NodeType.DNS){labels.add(e.title);sources.add(e);}
            new AlertDialog.Builder(this).setTitle("Выберите подписку DNS").setItems(labels.toArray(new String[0]),(d,i)->{
                SubscriptionSources.Entry e=sources.get(i);
                List<Profile> candidates=new ArrayList<>();
                for(Profile p:SubscriptionSources.presentProfiles(app.profiles,e==null?SubscriptionSources.currentMembers(entries):e.members)){
                    if(NodeType.of(p)!=NodeType.DNS)continue;
                    try{dnsNodeAddress(p);candidates.add(p);}catch(RuntimeException ignored){}
                }
                showServerSearch(labels.get(i),candidates,()->chooseDnsSubscription(picker,address),p->{
                    address.setText(dnsNodeAddress(p));picker.setSelection(dnsChoiceIndex(DnsSettings.Source.CUSTOM));
                });
            }).setNegativeButton("Отмена",null).show();
        }catch(RuntimeException invalid){importNotice(invalid.getMessage());}
    }
    private void saveManualDns(Spinner picker,EditText address,String previous){
        if(selectedDnsSource(picker)!=DnsSettings.Source.CUSTOM)return;
        String value=new DnsSettings.Endpoint(address.getText().toString()).address();
        if(value.equals(previous))return;
        for(Profile p:app.profiles)if(NodeType.of(p)==NodeType.DNS){
            try{if(value.equals(dnsNodeAddress(p)))return;}catch(RuntimeException ignored){}
        }
        try{app.addManualNode(Profile.parse(value));}catch(Exception invalid){throw new IllegalArgumentException(invalid.getMessage(),invalid);}
    }
    private void showManualDns(){
        EditText address=field("https://1.1.1.1/dns-query");
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Добавить DNS").setView(address).setNegativeButton("Отмена",null).setPositiveButton("Сохранить",null).create();
        dialog.show();dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            try{app.addManualNode(Profile.parse(new DnsSettings.Endpoint(address.getText().toString()).address()));openSavedSubscription(SubscriptionSources.addedId(NodeType.DNS),dialog);}
            catch(Exception invalid){address.setError(invalid.getMessage());}
        });
    }
    private void bindCustomDnsField(android.widget.Spinner picker,EditText address){
        LinearLayout parent=(LinearLayout)address.getParent();
        Button choose=button("…",MINT,PANEL);choose.setContentDescription("Выбрать DNS из подписки");
        int position=parent.indexOfChild(picker);
        LinearLayout.LayoutParams rowParams=(LinearLayout.LayoutParams)picker.getLayoutParams();
        parent.removeView(picker);
        LinearLayout row=box(false);row.setGravity(Gravity.CENTER_VERTICAL);
        row.addView(picker,new LinearLayout.LayoutParams(0,-2,1f));
        LinearLayout.LayoutParams chooseParams=new LinearLayout.LayoutParams(dp(48),dp(48));chooseParams.leftMargin=dp(8);
        row.addView(choose,chooseParams);
        parent.addView(row,position,rowParams);
        choose.setOnClickListener(v->chooseDnsSubscription(picker,address));
        address.setVisibility(selectedDnsSource(picker)==DnsSettings.Source.CUSTOM?View.VISIBLE:View.GONE);
        picker.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener(){
            public void onItemSelected(android.widget.AdapterView<?> parent,View view,int position,long id){address.setVisibility(DNS_CHOICES[position]==DnsSettings.Source.CUSTOM?View.VISIBLE:View.GONE);}
            public void onNothingSelected(android.widget.AdapterView<?> parent){}
        });
    }
    private SettingsPage<DnsSettings> dnsPage(SettingsRepository repo) {
        DnsSettings initial;
        try{initial=repo.dns().livePolicy();}catch(IllegalArgumentException e){initial=DnsSettings.liveDefaults();}
        LinearLayout wrap=box(true);wrap.setPadding(dp(20),dp(6),dp(20),dp(12));
        LinearLayout vpnCard=routeCard(wrap);routeHeading(vpnCard,"DNS через VPN","VPN",MINT);
        android.widget.Spinner vpnSource=dnsSourcePicker(vpnCard,"Источник DNS",initial.vpnSource);
        final String savedRemote=initial.remote.address(),savedDirect=initial.domestic.address(),savedBye=initial.byeDpi.address();
        EditText remote=field("Адрес");remote.setText(savedRemote);routeSpace(vpnCard,remote);
        bindCustomDnsField(vpnSource,remote);
        LinearLayout directCard=routeCard(wrap);routeHeading(directCard,"Обычный трафик","Direct",BLUE);
        android.widget.Spinner directSource=dnsSourcePicker(directCard,"Источник DNS",initial.directSource);
        EditText domestic=field("Адрес");domestic.setText(initial.domestic.address());routeSpace(directCard,domestic);
        bindCustomDnsField(directSource,domestic);
        LinearLayout byeCard=routeCard(wrap);routeHeading(byeCard,"Трафик с ByeDPI","ByeDPI",PEACH);
        android.widget.Spinner byeSource=dnsSourcePicker(byeCard,"Источник DNS",initial.byeDpiSource);
        EditText byeDns=field("Адрес");byeDns.setText(initial.byeDpi.address());routeSpace(byeCard,byeDns);
        bindCustomDnsField(byeSource,byeDns);
        wrap.addView(routeNote("DNS VPN — через сервер VPN. DNS сети — через обычную сеть. Авто для VPN использует защищённый DNS через туннель, для Direct и ByeDPI — DNS сети. DNS сети в разделе VPN тоже направляется напрямую, мимо VPN (недоступно в Lockdown)."));
        Button preset=button("Пресет Google / Яндекс (обычный DNS)",BLUE,PANEL);
        preset.setOnClickListener(v->new AlertDialog.Builder(this).setTitle("Пресет DNS")
            .setMessage("8.8.8.8 через VPN и 77.88.8.8 напрямую для однозначных прямых маршрутов. Обычный UDP DNS, без шифрования DNS-протоколом. Заменить адреса в черновике?")
            .setNegativeButton("Отмена",null).setPositiveButton("Применить",(d,w)->{
                vpnSource.setSelection(dnsChoiceIndex(DnsSettings.Source.CUSTOM));remote.setText("udp://8.8.8.8:53");domestic.setText("udp://77.88.8.8:53");directSource.setSelection(dnsChoiceIndex(DnsSettings.Source.CUSTOM));
            }).show());wrap.addView(preset);
        android.widget.Spinner strategy=new android.widget.Spinner(this);
        strategy.setAdapter(new android.widget.ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,
            new String[]{"IPv4 + IPv6","Только IPv4","Только IPv6"}));
        LinearLayout protocolCard=routeCard(wrap);routeHeading(protocolCard,"IP-стратегия DNS","",MINT);
        strategy.setSelection(initial.strategy.ordinal());palette.field(strategy);routeSpace(protocolCard,strategy);
        CheckBox fake=new CheckBox(this);fake.setText("FakeDNS (эксперимент, sing-box)");fake.setChecked(initial.fake);palette.check(fake);routeSpace(protocolCard,fake);
        LinearLayout hostsCard=routeCard(wrap);routeHeading(hostsCard,"DNS Hosts","",BLUE);
        hostsCard.addView(routeNote("Домен IP, по одному на строку"));
        EditText hosts=field("example.org 192.0.2.1");hosts.setSingleLine(false);hosts.setMinLines(3);hosts.setText(initial.hostText());routeSpace(hostsCard,hosts);
        routeSpace(wrap,routingButton("Проверить DNS",()->showDnsDiagnostic(
            "VPN: "+selectedDnsSource(vpnSource).label+" · Direct: "+selectedDnsSource(directSource).label
            +" · ByeDPI: "+selectedDnsSource(byeSource).label)));
        remote.setTag("settings-remote-dns");
        vpnSource.setTag("settings-vpn-dns-source");
        return new SettingsPage<>("DNS",
            "DNS VPN — запросы через VPN. Для Direct и ByeDPI выбирайте источники отдельно. В смешанном режиме источники автоматически применяются по однозначным доменным/GeoSite-правилам. При неоднозначных правилах IP/порт/приложение используется DNS основного профиля. В локальном режиме без VPN используется источник выбранного режима. DNS VPN без активного VPN недоступен. DNS сети выходят через обычную сеть.\n\nФормат своего DNS: IP-адрес, например https://1.1.1.1/dns-query, tcp://1.1.1.1:53, udp://1.1.1.1:53. DoT (tls://1.1.1.1) на обоих ядрах; FakeDNS — только в sing-box. TCP-переход ByeDPI не обслуживает UDP DNS. Независимый tun2socks поддерживает только DNS сети/Авто. AmneziaWG в режиме DNS по умолчанию использует DNS профиля.\n\nDNS Hosts: домен и IP через пробел, по одному на строку. Private DNS и собственный DoH приложений могут обходить эти настройки. Xray обрабатывает A/AAAA, прочие типы возвращают пустой ответ.",
            wrap,()->{DnsSettings next=new DnsSettings(true,false,fake.isChecked(),
                    remote.getText().toString(),domestic.getText().toString(),DnsSettings.Strategy.values()[strategy.getSelectedItemPosition()],hosts.getText().toString(),
                    selectedDnsSource(directSource),selectedDnsSource(byeSource),byeDns.getText().toString(),selectedDnsSource(vpnSource)!=DnsSettings.Source.AUTO,selectedDnsSource(vpnSource));
                saveManualDns(vpnSource,remote,savedRemote);saveManualDns(directSource,domestic,savedDirect);saveManualDns(byeSource,byeDns,savedBye);return next;});
    }

    private void showDnsDiagnostic(String selectedSources) {
        ScrollView scroll=new ScrollView(this);
        LinearLayout body=box(true);body.setPadding(dp(20),dp(8),dp(20),dp(16));scroll.addView(body);
        body.addView(routeNote("Выбрано в форме: "+selectedSources+"\nПроверяется текущий сеанс, а не несохранённые настройки. После изменений сохраните и переподключите VPN."));
        EditText domain=field("Домен");
        domain.setSingleLine(true);domain.setText("example.org");routeSpace(body,domain);
        body.addView(routeNote("Введите домен из нужного правила маршрутизации. Отправляются два DNS-запроса: точный домен и уникальный поддомен."));
        TextView report=text("",14,INK,false);report.setSingleLine(false);report.setTextIsSelectable(true);routeSpace(body,report);
        DnsDiagnostics.Snapshot current=app.state==IglaApp.State.ACTIVE?app.liveDnsSnapshot:null;
        DnsDiagnostics.Snapshot last=app.lastDnsAttempt;
        report.setText(current!=null?"Активный сеанс\n"+current.report:
            (last!=null?"Последняя сохранённая попытка запуска (не активный сеанс)\n"+last.report:
                "DNS-конфигурация активного ядра недоступна. Подключите Xray или sing-box."));
        styleForm(body);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Проверка DNS").setView(scroll)
            .setPositiveButton("Проверить",null).setNegativeButton("Закрыть",null).create();
        java.util.concurrent.atomic.AtomicBoolean closed=new java.util.concurrent.atomic.AtomicBoolean();
        dialog.setOnDismissListener(v->closed.set(true));dialog.show();
        Button run=dialog.getButton(AlertDialog.BUTTON_POSITIVE);
        run.setOnClickListener(v->{
            final DnsDiagnostics.Snapshot snapshot=app.liveDnsSnapshot;
            if(app.state!=IglaApp.State.ACTIVE||snapshot==null){
                DnsDiagnostics.Snapshot previous=app.lastDnsAttempt;
                report.setText("Нет активного сеанса Xray/sing-box для DNS-проверки."+
                    (previous==null?"":"\n\nПоследняя сохранённая попытка (не активна)\n"+previous.report));
                return;
            }
            final String name;
            try{name=DnsDiagnostics.domain(domain.getText().toString());}
            catch(IllegalArgumentException invalid){domain.setError("Укажите корректный домен");return;}
            run.setEnabled(false);domain.setEnabled(false);report.setText("Проверяем DNS через активный TUN…");
            Thread worker=new Thread(()->{
                String result=DnsDiagnostics.probe(getApplicationContext(),snapshot,name,
                    ()->closed.get()||app.state!=IglaApp.State.ACTIVE||app.liveDnsSnapshot!=snapshot);
                runOnUiThread(()->{
                    if(closed.get()||isFinishing()||isDestroyed()||!dialog.isShowing())return;
                    boolean changed=app.state!=IglaApp.State.ACTIVE||app.liveDnsSnapshot!=snapshot;
                    report.setText(changed?"Сеанс изменился. Повторите проверку.":result+"\n\n"+snapshot.report);
                    run.setEnabled(true);domain.setEnabled(true);
                });
            },"igla-dns-diagnostic");
            worker.setDaemon(true);worker.start();
        });
    }

    private SettingsPage<RoutingSettings> routingPage(SettingsRepository repo) {
        RoutingSettings old;
        try { old=repo.routing(); }
        catch(IllegalArgumentException e) { old=RoutingSettings.defaults(); }
        final RoutingSettings initial=old;
        LinearLayout wrap=box(true); wrap.setPadding(dp(20),dp(6),dp(20),dp(12));
        android.widget.Spinner mode=new android.widget.Spinner(this);
        java.util.List<RoutingSettings.Mode> modes=new ArrayList<>(java.util.Arrays.asList(
            RoutingSettings.Mode.GLOBAL,RoutingSettings.Mode.SELECTED,RoutingSettings.Mode.EXCLUDED,RoutingSettings.Mode.CUSTOM));
        modes.addAll(java.util.Arrays.asList(CountryRouting.manualModes()));
        java.util.List<String> labels=new ArrayList<>(java.util.Arrays.asList("Весь трафик через VPN","Только выбранные сайты","Кроме выбранных сайтов","Пользовательские правила"));
        for(RoutingSettings.Mode item:CountryRouting.manualModes())labels.add(CountryRouting.label(item));
        mode.setAdapter(new android.widget.ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,labels));
        int initialIndex=Math.max(0,modes.indexOf(initial.mode));
        mode.setSelection(initialIndex); wrap.addView(mode);
        TextView countryHint=text("",13,MUTED,false);countryHint.setSingleLine(false);wrap.addView(countryHint);
        CheckBox directFallback=new CheckBox(this);directFallback.setText("Остальной трафик напрямую");wrap.addView(directFallback);
        directFallback.setChecked(initial.fallback()==RoutingSettings.Action.DIRECT);
        Button countryTest=button("Найти рабочие стратегии ByeDPI",BLUE,PANEL);
        countryTest.setVisibility(!CountryByeDpi.country(modes.get(initialIndex)).isEmpty()&&ByeDpiScanner.available(this)?View.VISIBLE:View.GONE);
        countryTest.setOnClickListener(v->showCountryByeDpi(modes.get(mode.getSelectedItemPosition())));
        wrap.addView(countryTest,-1,-2);
        final int[] previous={initialIndex};
        final boolean[] selectionChanged={false};
        wrap.addView(text("DomainStrategy / разрешение имён",14,INK,false));
        android.widget.Spinner domainStrategy=new android.widget.Spinner(this);
        domainStrategy.setAdapter(new android.widget.ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,
            new String[]{"AsIs / без дополнительного разрешения","IPIfNonMatch (Xray)","IPOnDemand (Xray)","Resolve (sing-box)"}));
        domainStrategy.setSelection(initial.domainStrategy.ordinal());domainStrategy.setTag("settings-domain-strategy");wrap.addView(domainStrategy);
        wrap.addView(text("Домены и поддомены (для страны — дополнительные через VPN)",14,INK,false));
        EditText sites=field("example.org"); sites.setSingleLine(false); sites.setMinLines(3);
        sites.setText(String.join("\n",initial.sites)); wrap.addView(sites,-1,-2);
        wrap.addView(text("Правила (block / proxy / byedpi / direct; domain / exact / ip / port / geoip / geosite / app)",14,INK,false));
        EditText rules=field("proxy domain example.org"); rules.setSingleLine(false); rules.setMinLines(3);
        rules.setText(RoutingSettings.ruleText(initial.editableRules())); wrap.addView(rules,-1,-2);
        java.util.function.Consumer<RoutingSettings.Mode> updateHint=selected->{
            boolean country=CountryRouting.isPreset(selected);
            countryHint.setVisibility(country?View.VISIBLE:View.GONE);
            directFallback.setVisibility(country?View.VISIBLE:View.GONE);
            countryHint.setText("Правила страны загружены в редактор. Изменения вступят в силу после сохранения. Списки не исчерпывающие.");
            fieldVisible(sites,selected==RoutingSettings.Mode.SELECTED||selected==RoutingSettings.Mode.EXCLUDED||country);
            fieldVisible(rules,selected==RoutingSettings.Mode.CUSTOM||country);
        };
        updateHint.accept(modes.get(initialIndex));
        mode.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener(){
            @Override public void onItemSelected(android.widget.AdapterView<?> parent,View view,int index,long id){
                RoutingSettings.Mode selected=modes.get(index);
                if(index!=previous[0]){
                    selectionChanged[0]=true;previous[0]=index;
                    if(CountryRouting.isPreset(selected)){
                        rules.setText(RoutingSettings.ruleText(CountryRouting.rules(selected)));
                        directFallback.setChecked(CountryRouting.isBlockedOnly(selected));
                    }
                }
                updateHint.accept(selected);
                countryTest.setVisibility(!CountryByeDpi.country(selected).isEmpty()&&ByeDpiScanner.available(MainActivity.this)?View.VISIBLE:View.GONE);
            }
            @Override public void onNothingSelected(android.widget.AdapterView<?> parent){}
        });
        wrap.addView(text("Приложения",14,INK,false));
        android.widget.Spinner apps=new android.widget.Spinner(this);
        apps.setAdapter(new android.widget.ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,
            new String[]{"Все приложения","Только выбранные приложения","Кроме выбранных приложений"}));
        apps.setSelection(initial.apps.ordinal()); wrap.addView(apps);
        EditText packages=field("Пакеты приложений"); packages.setSingleLine(false); packages.setMinLines(2);
        packages.setText(String.join("\n",initial.packages)); wrap.addView(packages,-1,-2);
        Button choose=button("Выбрать приложения",BLUE,PANEL);
        choose.setOnClickListener(v->chooseRoutingApps(packages)); wrap.addView(choose);
        CheckBox ad=new CheckBox(this); ad.setText("Блокировать указанные рекламные домены"); ad.setChecked(initial.blockAds); wrap.addView(ad);
        EditText ads=field("Рекламные домены"); ads.setSingleLine(false); ads.setMinLines(2);
        ads.setText(String.join("\n",initial.ads)); wrap.addView(ads,-1,-2);
        Runnable appsVisibility=()->{boolean on=apps.getSelectedItemPosition()!=0;packages.setVisibility(on?View.VISIBLE:View.GONE);choose.setVisibility(on?View.VISIBLE:View.GONE);};
        appsVisibility.run();
        apps.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener(){
            public void onItemSelected(AdapterView<?> p,View v,int i,long l){appsVisibility.run();}
            public void onNothingSelected(AdapterView<?> p){}
        });
        ads.setVisibility(ad.isChecked()?View.VISIBLE:View.GONE);
        ad.setOnCheckedChangeListener((v,on)->ads.setVisibility(on?View.VISIBLE:View.GONE));
        mode.setTag("settings-routing-mode");
        sites.setTag("settings-routing-sites");
        return new SettingsPage<>("Маршрутизация",
            "Весь трафик — через VPN. Только выбранные сайты — указанные домены через VPN, остальные напрямую. Кроме выбранных сайтов — указанные домены напрямую, остальные через VPN. Пользовательские правила — отдельные условия, по умолчанию через VPN. Выбор страны загружает редактируемые правила. «Всё, кроме местных»: указанные местные сервисы напрямую, остальные через VPN. «Только заблокированные»: через VPN идут указанные сервисы, остальные напрямую. Галочка меняет маршрут по умолчанию. Списки не исчерпывающие. При запуске страна определяется по публичному IP; api.country.is видит исходный IP. Изменение только после подтверждения.\n\nДомены и поддомены: один домен на строку, например youtube.com. Правила: действие + тип + значение, например proxy domain youtube.com, direct ip 192.0.2.0/24, block port 25. Тип exact означает только точный домен. Для геокатегорий сначала установите базы, выберите пользовательские правила, затем добавьте, например direct geoip de или block geosite category-ads-all. Категории разных источников могут различаться. GeoSite применяется также к раздельному DNS; GeoIP применяется к трафику, а не к выбору DNS-сервера. AsIs не добавляет разрешение имён. IPIfNonMatch (Xray) разрешает при отсутствии совпадения, IPOnDemand — при IP-условии; второй проход возможен только при fallback VPN. Resolve (sing-box) — отдельная нативная стратегия для назначения с доменным именем, не точный аналог Xray. Распознанный домен сам по себе не гарантирует замену исходного IP. При IPIfNonMatch совпадение в первом проходе имеет приоритет над IP после DNS; IPOnDemand может дать другой результат. Для разрешения имён включите DNS без FakeDNS. Приоритет Block → Proxy → Direct.\n\nПриложения: выберите все, только выбранные или исключите выбранные. Блокировка рекламы работает по введённым доменам. igLA остаётся в TUN для диагностики.\n\nDirect означает выход без VPN. Доменные правила зависят от распознавания домена: скрытый DNS/ECH и IP-only соединения могут не совпасть. По умолчанию DNS идёт через VPN; раздельный DNS настраивается отдельно.",
            wrap,()->new RoutingSettings(!selectionChanged[0]&&CountryRouting.isAuto(initial.mode)?RoutingSettings.Mode.COUNTRY_AUTO:CountryRouting.variant(modes.get(mode.getSelectedItemPosition()),directFallback.isChecked()),
                    RoutingSettings.Apps.values()[apps.getSelectedItemPosition()],RoutingSettings.lines(sites.getText().toString()),
                    RoutingSettings.lines(packages.getText().toString()),RoutingSettings.parseRules(rules.getText().toString()),
                    ad.isChecked(),RoutingSettings.lines(ads.getText().toString()),RoutingSettings.DomainStrategy.values()[domainStrategy.getSelectedItemPosition()],CountryRouting.isPreset(modes.get(mode.getSelectedItemPosition())),
                    !selectionChanged[0]&&directFallback.isChecked()==(initial.fallback()==RoutingSettings.Action.DIRECT)?initial.fallbackOverride:null,
                    !selectionChanged[0]?initial.udpRules:java.util.Collections.emptyList()));
    }

    private void showGeoDataSettings(){
        ScrollView scroll=new ScrollView(this);
        LinearLayout root=box(true);root.setPadding(dp(16),dp(8),dp(16),dp(12));scroll.addView(root);
        addGeoControls(root);
        new AlertDialog.Builder(this).setTitle("Геоданные").setView(scroll).setPositiveButton("Закрыть",null).show();
    }

    private void addGeoControls(LinearLayout wrap){
        wrap.addView(text("GeoIP: cn, de, ru, ua, us. GeoSite: cn, category-ru, category-ads-all, google, telegram, youtube.",13,MUTED,false));
        TextView geoStatus=text(GeoStore.status(this),13,MUTED,false);wrap.addView(geoStatus);
        Button geoDownload=button("Установить геобазы (около 26 МБ)",BLUE,PANEL);
        geoDownload.setTag("settings-geo-install");
        geoDownload.setOnClickListener(v->new AlertDialog.Builder(this)
            .setTitle("Установить геобазы")
            .setMessage("Полные DAT и наборы SRS фиксированных версий будут загружены напрямую по HTTPS, без VPN. Установка проверяет SHA-256. Продолжить?")
            .setNegativeButton("Отмена",null)
            .setPositiveButton("Загрузить",(d,w)->{
                if(app.state!=State.IDLE||app.checking||app.importing)return;
                geoDownload.setEnabled(false);geoStatus.setText("Загрузка и проверка…");
                new Thread(()->{
                    String result;
                    try{GeoStore.install(getApplicationContext());result=GeoStore.status(this);}
                    catch(Exception e){result="Не установлено: "+e.getMessage();}
                    final String message=result;
                    runOnUiThread(()->{geoDownload.setEnabled(true);geoStatus.setText(message);});
                },"geo-download").start();
            }).show());
        wrap.addView(geoDownload);
        Button geoAuto=button("Автообновление геобаз",BLUE,PANEL);
        geoAuto.setTag("settings-geo-auto");
        TextView geoAutoStatus=text(geoUpdateStatus(),13,MUTED,false);wrap.addView(geoAutoStatus);
        geoAuto.setOnClickListener(v->showGeoUpdateSettings(geoAutoStatus));
        wrap.addView(geoAuto);
    }
    private void chooseRoutingApps(EditText packages) {
        chooseRoutingApps(new java.util.LinkedHashSet<>(RoutingSettings.lines(packages.getText().toString())),
            selected->packages.setText(String.join("\n",selected)));
    }
    private void chooseRoutingApps(java.util.Set<String> initial,java.util.function.Consumer<java.util.Set<String>> done) {
        PackageManager pm=getPackageManager();
        java.util.Set<String> selected=new java.util.LinkedHashSet<>(initial);
        java.util.Set<String> installed=new java.util.LinkedHashSet<>(selected);
        Intent launcher=new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        for(android.content.pm.ResolveInfo info:pm.queryIntentActivities(launcher,0))
            if(info.activityInfo!=null&&!info.activityInfo.packageName.equals(getPackageName()))installed.add(info.activityInfo.packageName);
        java.util.Map<String,String> names=new java.util.HashMap<>();
        for(String pkg:installed)names.put(pkg,routingAppName(pkg));
        List<String> ordered=new ArrayList<>(installed);
        ordered.sort(java.util.Comparator.comparing((String pkg)->names.get(pkg).toLowerCase(Locale.ROOT)).thenComparing(pkg->pkg));
        List<String> visible=new ArrayList<>(ordered);
        LinearLayout content=box(true);content.setPadding(dp(14),dp(6),dp(14),dp(8));
        EditText search=field("Поиск приложений");content.addView(search,-1,-2);
        TextView selectedCount=routeNote("Выбрано: "+selected.size());routeSpace(content,selectedCount);
        ListView list=new ListView(this);list.setDivider(null);list.setDividerHeight(dp(5));
        content.addView(list,new LinearLayout.LayoutParams(-1,dp(320)));
        BaseAdapter adapter=new BaseAdapter(){
            public int getCount(){return visible.size();}
            public Object getItem(int position){return visible.get(position);}
            public long getItemId(int position){return position;}
            public View getView(int position,View convert,ViewGroup parent){
                String pkg=visible.get(position);
                LinearLayout row=box(false);row.setPadding(dp(10),dp(6),dp(6),dp(6));row.setBackground(shape(PANEL,14,EDGE));
                addRoutingAppIcon(row,pkg);
                LinearLayout label=box(true);label.addView(text(names.get(pkg),15,INK,true));label.addView(text(pkg,12,MUTED,false));flex(row,label);
                row.addView(routePill("App",BLUE));
                CheckBox check=new CheckBox(MainActivity.this);palette.check(check);check.setChecked(selected.contains(pkg));row.addView(check);
                check.setContentDescription(names.get(pkg));
                check.setOnClickListener(v->{if(check.isChecked())selected.add(pkg);else selected.remove(pkg);selectedCount.setText("Выбрано: "+selected.size());});
                row.setOnClickListener(v->{if(!selected.add(pkg))selected.remove(pkg);check.setChecked(selected.contains(pkg));selectedCount.setText("Выбрано: "+selected.size());});
                return row;
            }
        };
        list.setAdapter(adapter);
        search.addTextChangedListener(new TextWatcher(){
            public void beforeTextChanged(CharSequence s,int start,int count,int after){}
            public void onTextChanged(CharSequence s,int start,int before,int count){
                String query=s.toString().trim().toLowerCase(Locale.ROOT);visible.clear();
                for(String pkg:ordered)if(names.get(pkg).toLowerCase(Locale.ROOT).contains(query)||pkg.toLowerCase(Locale.ROOT).contains(query))visible.add(pkg);
                adapter.notifyDataSetChanged();
            }
            public void afterTextChanged(Editable e){}
        });
        showRouteDialog(new AlertDialog.Builder(this).setTitle("Приложения").setView(content)
            .setNegativeButton("Отмена",null).setPositiveButton("Готово",(dialog,w)->done.accept(new java.util.LinkedHashSet<>(selected))));
    }

    private void toggleGateway(){
        if(GatewaySharingService.busy){
            if(GatewaySharingService.attachedActive){startService(new Intent(this,GatewaySharingService.class).setAction(GatewaySharingService.STOP));return;}
            startActivity(new Intent(this,GatewaySharingActivity.class));return;
        }
        if(GatewaySharingPolicy.validType(GatewaySharingService.pendingType(this))){startActivity(new Intent(this,GatewaySharingActivity.class));return;}
        gatewayStart(GatewaySharingService.options(this).getInt("type",0));
    }
    private void openGatewayOptions(){
        String[] modes={"Wi-Fi · использовать активный VPN","USB · использовать активный VPN","Статистика и диагностика","Прокси-раздача (HTTP/SOCKS)","Gateway Lab / Shizuku"};
        new AlertDialog.Builder(this).setTitle("Раздача VPN").setItems(modes,(d,i)->{
            if(i==0||i==1){if(GatewaySharingService.busy){startActivity(new Intent(this,GatewaySharingActivity.class));return;}gatewayStart(i);}
            else if(i==2)startActivity(new Intent(this,GatewaySharingActivity.class));
            else if(i==3){if(app.state==State.ACTIVE)showSharing();else importNotice("Сначала подключите VPN");}else startActivity(new Intent(this,GatewayLabActivity.class));
        }).setNegativeButton("Закрыть",null).show();
    }
    private void gatewayStart(int type){
        if(app.specialVpn())return;
        if(app.state!=State.ACTIVE){importNotice("Сначала подключите VPN телефона");return;}
        if(!GatewaySharingService.allowed(this)){startActivity(new Intent(this,GatewayLabActivity.class));return;}
        if(gatewayPreparing||GatewaySharingService.busy)return;
        if(app.shareGateway!=null&&app.shareGateway.running()){importNotice("Сначала остановите прокси-раздачу");return;}
        GatewayAttachedSession session=app.attachedSession;
        if(session!=null&&session.valid(this)){showGatewayConsent(type);return;}
        gatewayPreparing=true;gatewayWaitType=type;gatewayWaitUntil=android.os.SystemClock.elapsedRealtime()+7000;
        GatewayAttachedSession.lastCaptureStatus="RECHECK_ACTIVE_VPN";
        render();awaitGatewaySession();
    }
    private void awaitGatewaySession(){
        if(!gatewayPreparing)return;
        if(!resumed||app.state!=State.ACTIVE||GatewaySharingService.busy){gatewayPreparing=false;return;}
        GatewayAttachedSession session=app.attachedSession;
        if(session!=null&&session.valid(this)){gatewayPreparing=false;render();showGatewayConsent(gatewayWaitType);return;}
        if(android.os.SystemClock.elapsedRealtime()>=gatewayWaitUntil){
            gatewayPreparing=false;render();
            new AlertDialog.Builder(this).setTitle("Не удалось подключить раздачу к VPN")
                .setMessage("Активная VPN-сессия не подтверждена для Gateway.\n"+GatewayAttachedSession.lastCaptureStatus+"\n\nТребуются мобильный интернет, выключенные Wi-Fi-клиент и Bluetooth, доступ Shizuku. Отдельный VPN не запускается.")
                .setPositiveButton("Диагностика",(d,w)->startActivity(new Intent(this,GatewaySharingActivity.class))).setNegativeButton("Закрыть",null).show();return;
        }
        try{startService(new Intent(this,TunnelService.class).setAction(TunnelService.REFRESH_GATEWAY));}
        catch(RuntimeException e){gatewayPreparing=false;render();importNotice("Не удалось проверить активный VPN");return;}
        themeHandler.postDelayed(gatewayWaitTick,500);
    }
    private void showGatewayConsent(int type){
        int initial=GatewaySharingService.options(this).getInt("protection",GatewayProtectionPolicy.STOP);
        if(!GatewayProtectionPolicy.valid(initial))initial=GatewayProtectionPolicy.STOP;
        final int[] mode={initial};
        new AlertDialog.Builder(this).setTitle((type==0?"Wi-Fi":"USB")+" · активный VPN\nВозможен прямой выход при сбое")
            .setSingleChoiceItems(new String[]{"Защита выключена","Остановить при сбое","До двух попыток восстановления"},initial,(d,w)->mode[0]=w)
             .setNegativeButton("Отмена",null).setPositiveButton("Включить · возможны утечки",(d,w)->{
                if(app.attachedSession==null||!app.attachedSession.valid(this)||GatewaySharingService.busy){importNotice("VPN-сессия изменилась. Повторите включение раздачи.");return;}
                GatewaySharingService.options(this).edit().putInt("type",type).putInt("protection",mode[0]).apply();
                try{startForegroundService(new Intent(this,GatewaySharingService.class).setAction(GatewaySharingService.START).putExtra("attached",true).putExtra("consent",true).putExtra("type",type).putExtra("protection",mode[0]));}
                catch(RuntimeException e){app.error("Не удалось включить раздачу");app.refresh();}
            }).show();
    }
    private void showSharing(){
        if(app.specialVpn())return;
        if(app.state!=State.ACTIVE)return;
        ShareGateway g=app.shareGateway;
        if(g!=null&&g.running()){
            String info="IP: "+g.lan.address.getHostAddress()+"\nПорт HTTP CONNECT / SOCKS5: "+g.port+"\nUDP: "+(g.udpEnabled?"включён (если сервер поддерживает)":"выключен")+"\nЛогин: "+g.user+"\nПароль: "+g.password;
            LinearLayout panel=box(true);panel.setPadding(dp(16),dp(8),dp(16),dp(8));
            TextView details=text(info+"\n\n"+g.status(),14,INK,false);details.setSingleLine(false);panel.addView(details);
            Button clients=button("Клиенты · отключить",BLUE,PANEL);panel.addView(clients,-1,-2);
            Button help=button("Как подключить компьютер",BLUE,PANEL);panel.addView(help,-1,-2);
            Button pac=button("Копировать PAC (без пароля)",BLUE,PANEL);panel.addView(pac,-1,-2);
            pac.setOnClickListener(v->getSystemService(android.content.ClipboardManager.class).setPrimaryClip(android.content.ClipData.newPlainText("igLA proxy.pac",ShareClientConfig.pac(g.lan.address.getHostAddress(),g.port))));
            Button qr=button("QR адреса прокси",BLUE,PANEL);panel.addView(qr,-1,-2);
            qr.setOnClickListener(v->showShareQr(g));
            ScrollView scroll=new ScrollView(this);scroll.addView(panel);
            AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Раздача VPN").setView(scroll)
                .setPositiveButton("Закрыть",null).setNeutralButton("Копировать",(d,w)->{
                    android.content.ClipboardManager cm=getSystemService(android.content.ClipboardManager.class);
                    android.content.ClipData clip=android.content.ClipData.newPlainText("igLA LAN",info);
                    if(Build.VERSION.SDK_INT>=33){android.os.PersistableBundle extra=new android.os.PersistableBundle();extra.putBoolean("android.content.extra.IS_SENSITIVE",true);clip.getDescription().setExtras(extra);}
                    cm.setPrimaryClip(clip);
                }).setNegativeButton("Выключить",(d,w)->startService(new Intent(this,TunnelService.class).setAction(TunnelService.SHARE_STOP))).create();
            
            dialog.show();
            clients.setOnClickListener(v->{dialog.dismiss();showSharingClients(g);});
            help.setOnClickListener(v->new AlertDialog.Builder(this).setTitle("Подключение клиента")
                .setMessage("Подключите компьютер к выбранной Wi-Fi сети или USB-модему телефона. В браузере или приложении задайте HTTP CONNECT либо SOCKS5, IP, порт и логин/пароль из окна раздачи. Windows/macOS: системный прокси для поддерживаемых приложений; Firefox: ручной SOCKS5 с удалённым DNS; Linux: настройки прокси приложения. HTTP CONNECT — HTTPS, обычные HTTP-запросы без CONNECT не поддерживаются. SOCKS5 UDP доступен в совместимых клиентах и при поддержке сервером. Для всего устройства требуется отдельный туннель. PAC: сохраните скопированный текст как proxy.pac и укажите локальный файл в совместимом клиенте. PAC не содержит логин или пароль и не использует DIRECT fallback. Используйте доверенную LAN: локальная авторизация не зашифрована.")
                .setPositiveButton("Закрыть",null).show());
            return;
        }
        List<ShareLan> lans=ShareLan.list();
        if(lans.isEmpty()){
            new AlertDialog.Builder(this).setTitle("Раздача VPN").setMessage("Включите Wi-Fi точку доступа или USB-модем в системных настройках. Подключите клиент, затем вернитесь сюда. Нет подходящего IPv4 LAN-интерфейса.")
                .setPositiveButton("Закрыть",null).setNeutralButton("Настройки сети",(d,w)->startActivity(new Intent(android.provider.Settings.ACTION_WIRELESS_SETTINGS))).show();return;
        }
        String[] names=new String[lans.size()];for(int i=0;i<names.length;i++)names[i]=lans.get(i).label();
        new AlertDialog.Builder(this).setTitle("Выберите LAN для раздачи").setItems(names,(d,w)->{
            ShareLan lan=lans.get(w);
            LinearLayout content=box(true);content.setPadding(dp(16),dp(8),dp(16),dp(8));
            EditText port=field("Порт");port.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);port.setText(Integer.toString(ShareGateway.DEFAULT_PORT));content.addView(port);
            CheckBox udp=new CheckBox(this);udp.setText("SOCKS5 UDP (экспериментально, нужен UDP на сервере)");udp.setChecked(false);content.addView(udp);
            TextView help=text("HTTP CONNECT и SOCKS5 с паролем. Весь прокси-трафик через выбранный VPN-сервер независимо от локальных правил. Не полноценный VPN клиента. Включайте только в доверенной LAN. Клиентов можно отключить в окне раздачи.",13,MUTED,false);
            help.setSingleLine(false);content.addView(help);
            styleForm(content);
        AlertDialog confirm=new AlertDialog.Builder(this).setTitle(lan.label()).setView(content).setNegativeButton("Отмена",null).setPositiveButton("Включить",null).create();
            confirm.show();confirm.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
                try{int p=Integer.parseInt(port.getText().toString());if(p<1024||p>65535)throw new NumberFormatException();
                    if(app.state==State.ACTIVE)startService(new Intent(this,TunnelService.class).setAction(TunnelService.SHARE_START).putExtra("lan",lan.label()).putExtra("port",p).putExtra("udp",udp.isChecked()));
                    confirm.dismiss();
                }catch(NumberFormatException e){port.setError("1024–65535");}
            });
        }).setNegativeButton("Отмена",null).show();
    }
    private void showShareQr(ShareGateway g){
        if(app.shareGateway!=g||!g.running())return;
        try{
            String uri=ShareClientConfig.endpoint(g.lan.address.getHostAddress(),g.port);
            com.google.zxing.common.BitMatrix matrix=new com.google.zxing.qrcode.QRCodeWriter().encode(uri,com.google.zxing.BarcodeFormat.QR_CODE,512,512);
            int[] pixels=new int[512*512];for(int y=0;y<512;y++)for(int x=0;x<512;x++)pixels[y*512+x]=matrix.get(x,y)?0xff000000:0xffffffff;
            android.graphics.Bitmap image=android.graphics.Bitmap.createBitmap(pixels,512,512,android.graphics.Bitmap.Config.ARGB_8888);
            ImageView view=new ImageView(this);view.setImageBitmap(image);view.setAdjustViewBounds(true);
            new AlertDialog.Builder(this).setTitle("Адрес SOCKS5 · без пароля").setView(view).setMessage(uri+"\nВведите логин и пароль отдельно. QR — текстовый адрес, не универсальный профиль VPN.").setPositiveButton("Закрыть",null).show();
        }catch(Exception e){app.error("Не удалось создать QR");app.refresh();}
    }
    private void showSharingClients(ShareGateway gateway){
        if(app.shareGateway!=gateway||!gateway.running())return;
        List<String> ids=gateway.clientIds();
        new AlertDialog.Builder(this).setTitle("Отключить и заблокировать клиента до конца сессии")
            .setItems(ids.toArray(new String[0]),(d,w)->startService(new Intent(this,TunnelService.class).setAction(TunnelService.SHARE_REVOKE).putExtra("client",ids.get(w))))
            .setNegativeButton("Закрыть",null).show();
    }

    private java.util.Set<String> currentScanScope(){
        java.util.Set<String> ids=new java.util.LinkedHashSet<>();
        if(adapter!=null&&displayed!=null)for(int i:adapter.matchingIndices()){if(NodeType.vpn(displayed.get(i))&&(!exportSelection.active()||exportSelection.contains(displayed.get(i))))ids.add(ProfileList.identityAt(displayed,i));}
        return ids;
    }
    private void showScan() {
        if(app.subscriptionType(sourceFilter)!=NodeType.VPN||!canChoose()||app.checking||app.profiles.isEmpty())return;
        java.util.Set<String> scope=currentScanScope();
        if(scope.isEmpty()){importNotice("Нет серверов для проверки");return;}
        ScanCheckpoint saved=app.resumableScan();
        if(saved!=null&&saved.settingsMatch(new SettingsRepository(this,SettingsRepository.Scope.VPN).scanSettingsSignature())&&scope.equals(saved.targets(app.profiles).stream().map(ProfileList::identity).collect(java.util.stream.Collectors.toSet()))){
            new AlertDialog.Builder(this).setTitle("Проверка серверов")
                .setMessage("Сохранено "+app.checkpointCount()+" из "+saved.targets(app.profiles).size()+" результатов · "+app.scanPayloadLabel()+" · "+(saved.byeDpi?"VPN + ByeDPI (где возможно)":"VPN")
                    +(app.checkpointNetworkChanged()?"\nСеть изменилась: результаты будут проверены заново.":"")
                    +(app.state==State.ACTIVE?"\nАктивный VPN будет отключён.":""))
                .setPositiveButton("Продолжить",(d,w)->startScanDraft(null,new ScanOptions(saved.minimum,saved.maxPing,saved.throughTun,saved.deleteBad,saved.timeouts),saved.engine,true,saved))
                .setNeutralButton("Новая проверка",(d,w)->showNewScan(saved))
                .setNegativeButton("Отмена",null).show();
            return;
        }
        showNewScan(null);
    }

    private void showNewScan(ScanCheckpoint saved){
        if(!canChoose()||app.checking||app.profiles.isEmpty())return;
        // A resumed checkpoint must never overwrite defaults for a new check.
        android.content.SharedPreferences scanPrefs=getPreferences(MODE_PRIVATE);
        double minimum=2.0;try{minimum=Double.parseDouble(scanPrefs.getString("scanMinimum","2.0"));}catch(NumberFormatException ignored){}
        long maximum=scanPrefs.getLong("scanMaxPing",ScanPolicy.DEFAULT_MAX_PING_MS);
        ScanOptions initial=new ScanOptions(minimum,maximum,scanThroughTun,scanDeleteBad,ScanTimeouts.DEFAULT);
        SettingsPage<ScanOptions> page=scanPage(initial);
        LinearLayout form=page.form;
        form.setFocusableInTouchMode(true);
        java.util.List<String> modes=new java.util.ArrayList<>();
        for(String mode:new String[]{EngineManager.AUTO,EngineManager.XRAY,EngineManager.SING})
            if(app.engines.available(mode))modes.add(mode);
        Spinner engine=new Spinner(this);
        engine.setTag("scan-dialog-engine");
        engine.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,modes.stream().map(EngineManager::label).toArray(String[]::new)));
        engine.setSelection(Math.max(0,modes.indexOf(saved==null?app.engines.mode():saved.engine)));
        form.addView(text("Ядро (для проверки и подключения)",14,INK,false),0);
        form.addView(engine,1,new LinearLayout.LayoutParams(-1,-2));
        if(BuildConfig.SINGLE_APK_TUN){
            LinearLayout profiles=box(true);
            addProfileSelectors(profiles,()->ProfileCatalog.Use.SCAN);
            refreshProfileSelectors(profiles,ProfileCatalog.Use.SCAN);
            form.addView(profiles,-1,-2);
        }
        TextView searchNote=routeNote("DNS и ByeDPI определяются выбранным транспортным пресетом. Системный VPN используется только при проверке через TUN или когда выбранные параметры требуют интерфейса. Тестовый трафик идёт через проверяемый сервер."+
            (!BuildConfig.SINGLE_APK_TUN?"\nВ этой сборке Xray поддерживает проверку скорости только через прокси. Для проверки Xray через TUN нужна одноапковая сборка со встроенным TUN.":""));
        form.addView(searchNote,-1,-2);
        CheckBox hy2Offer=new CheckBox(this);
        hy2Offer.setText("Разрешить HY2 без проверки сертификата");
        hy2Offer.setChecked(scanAutoHy2Insecure);form.addView(hy2Offer);
        form.addView(text("Только при ошибке сертификата: повторная HTTPS-проверка через sing-box. Успешный результат сохранит отключённую проверку TLS для этого сервера. Это допускает атаку посредника (MITM).",12,MUTED,false));
        TextView estimate=text("",13,MUTED,false);
        form.addView(estimate,-1,-2);
        Runnable budget=()->{
            String mode=modes.get(Math.max(0,engine.getSelectedItemPosition()));
            long mib=app.profiles.size()*2L*(EngineManager.AUTO.equals(mode)?2:1);
            estimate.setText("До "+mib+" МиБ тестовых данных плюс служебный трафик. При несовместимости выбранного ядра проверяется второе. Резервная копия удалённых серверов сохраняется."
                +(app.state==State.ACTIVE?"\nАктивный VPN будет отключён.":"")
                +(app.profiles.stream().anyMatch(Profile::isAwg)?"\nAmneziaWG проверяется через TUN независимо от выбранного режима проверки.":""));
        };
        engine.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener(){
            public void onItemSelected(AdapterView<?> parent,View view,int position,long id){budget.run();}
            public void onNothingSelected(AdapterView<?> parent){}
        });
        budget.run();
        styleSettingsForm(form);
        ScrollView scroll=new ScrollView(this);
        scroll.addView(form,new ScrollView.LayoutParams(-1,-2));
        AlertDialog.Builder builder=new AlertDialog.Builder(this).setTitle("Новая проверка")
            .setView(scroll).setNegativeButton("Отмена",null)
            .setPositiveButton("Проверить все",null);
        AlertDialog dialog=builder.create();
        dialog.setOnShowListener(ignored->{
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
                scanByeDpi=new SettingsRepository(this,SettingsRepository.Scope.SCAN).scanByeDpi();
                if(scanByeDpi&&!ByeDpiScanner.available(this)){importNotice("ByeDPI отсутствует в этой сборке");return;}
                scanAutoHy2Insecure=hy2Offer.isChecked();
                getPreferences(MODE_PRIVATE).edit().putBoolean("scanAutoHy2Insecure",scanAutoHy2Insecure).apply();
                applyScanDialog(dialog,page,engine,modes,saved,true);
            });
        });
        dialog.show();
        if(dialog.getWindow()!=null)dialog.getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE|WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN);
        form.requestFocus();
    }

    private void applyScanDialog(AlertDialog dialog,SettingsPage<ScanOptions> page,Spinner engine,
                                 java.util.List<String> modes,ScanCheckpoint saved,boolean forceNew){
        if(!canChoose()||app.checking||app.profiles.isEmpty()||app.systemAlwaysOn)return;
        if(!forceNew&&saved!=null&&app.resumableScan()!=saved){
            importNotice("Прогресс изменился. Откройте проверку заново.");return;
        }
        try{
            ScanOptions draft=page.read.get();
            String mode=modes.get(engine.getSelectedItemPosition());
            if(!app.engines.available(mode))throw new IllegalArgumentException("Ядро недоступно");
            // The selected scan transport is validated by the isolated
            // candidate checker, not by the currently active VPN routing.
            boolean resume=saved!=null&&!forceNew&&saved.matches(BuildConfig.VERSION_NAME,mode,draft.minimum,draft.ping,draft.tun,draft.delete,draft.timeouts,scanByeDpi);
            if(saved!=null&&!forceNew&&!resume){
                new AlertDialog.Builder(this).setTitle("Начать новую проверку?")
                    .setMessage("Параметры изменились. Результаты сохранённой проверки не будут использованы; резервная копия сохранится.")
                    .setNegativeButton("Отмена",null)
                    .setPositiveButton("Начать",(d,w)->startScanDraft(dialog,draft,mode,false,saved)).show();
            }else startScanDraft(dialog,draft,mode,resume,saved);
        }catch(RuntimeException invalid){
            importNotice(invalid instanceof NumberFormatException?"Введите корректную скорость и задержку":invalid.getMessage());
        }
    }

    private void startScanDraft(AlertDialog dialog,ScanOptions options,String mode,boolean resume,ScanCheckpoint saved){
        if(!canChoose()||app.checking||app.profiles.isEmpty()||app.systemAlwaysOn||(resume&&saved!=null&&app.resumableScan()!=saved))return;
        app.pendingScanScope=currentScanScope();
        app.scanSourceId=sourceFilter;
        if(app.pendingScanScope.isEmpty()){importNotice("Нет серверов для проверки");return;}
        app.hy2RetryTargets.clear();
        if(resume&&saved!=null&&!saved.settingsMatch(new SettingsRepository(this,SettingsRepository.Scope.VPN).scanSettingsSignature())){
            importNotice("Настройки поиска изменились. Начните новую проверку.");return;
        }
        if(resume&&saved!=null)scanByeDpi=saved.byeDpi;
        else scanByeDpi=new SettingsRepository(this,SettingsRepository.Scope.SCAN).scanByeDpi();
        if(scanByeDpi&&!ByeDpiScanner.available(this)){importNotice("ByeDPI отсутствует в сборке");return;}
        scanMinimum=options.minimum;scanMaxPing=options.ping;scanThroughTun=options.tun;scanDeleteBad=options.delete;scanTimeouts=options.timeouts;
        if(!resume)getPreferences(MODE_PRIVATE).edit().putLong("scanMaxPing",scanMaxPing)
            .putString("scanMinimum",Double.toString(scanMinimum)).putBoolean("scanThroughTun",scanThroughTun)
            .putBoolean("scanPruneV2",scanDeleteBad).apply();
        pendingScanEngine=mode;
        scanResume=resume;scanPending=true;checkOnly=false;autoPending=false;app.cancelChecks();
        if(dialog!=null)dialog.dismiss();
        if(app.state==State.ACTIVE){scanAfterStop=true;disconnect();}else requestVpn();
    }

    private void confirmRestore() {
        if(app.state!=State.IDLE || app.importing || !app.hasBackup()) return;
        new AlertDialog.Builder(this).setTitle("Вернуть список до удаления?")
                .setMessage("Текущий список будет заменён резервной копией; проверку нужно выполнить снова.")
                .setNegativeButton("Отмена",null).setPositiveButton("Восстановить",(a,b)->app.restoreBackup()).show();
    }

    private boolean canExport() { return !app.importing && !app.profiles.isEmpty(); }

    private void updateSelectionBar(){
        if(selectionBar==null)return;
        selectionBar.setVisibility(exportSelection.active()?View.VISIBLE:View.GONE);
        selectionCount.setText("Выбрано: "+exportSelection.count());
        selectionActions.setEnabled(exportSelection.active()&&(canExport()||canChoose()));
    }
    private void showSelectionActions(){
        if(!exportSelection.active())return;
        PopupMenu menu=new PopupMenu(this,selectionActions);
        menu.getMenu().add(0,1,0,"Скопировать в…").setEnabled(canChoose());
        menu.getMenu().add(0,2,1,"Экспорт").setEnabled(canExport());
        android.text.SpannableString deleteLabel=new android.text.SpannableString("Удалить");
        deleteLabel.setSpan(new android.text.style.ForegroundColorSpan(0xffd32f2f),0,deleteLabel.length(),android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        menu.getMenu().add(0,3,2,deleteLabel).setEnabled(canChoose());
        menu.setOnMenuItemClickListener(item->{
            if(!exportSelection.active())return false;
            switch(item.getItemId()){
                case 1:
                    List<Profile> selected=exportSelection.snapshot(app.profiles);
                    if(selected.size()!=exportSelection.count()){
                        exportSelection.retain(app.profiles);updateSelectionBar();adapter.notifyDataSetChanged();
                        importNotice("Список изменился. Проверьте выбранные серверы");return true;
                    }
                    showTransferSubscription(selected,true);return true;
                case 2:exportSelected();return true;
                case 3:deleteSelected();return true;
                default:return false;
            }
        });
        menu.show();
    }
    private void clearExportSelection(){
        if(!exportSelection.active())return;
        finishProfileDrag(false);
        exportSelection.clear();
        updateSelectionBar();
        if(adapter!=null)adapter.notifyDataSetChanged();
    }
    private void toggleExportSelection(Profile item){
        if(!canExport()||!app.profiles.contains(item))return;
        exportSelection.toggle(item);
        updateSelectionBar();
        adapter.notifyDataSetChanged();
    }
    private void tapServer(Profile item){
        if(exportSelection.active())toggleExportSelection(item);
        else if(NodeType.vpn(item))chooseServer(app.profiles.indexOf(item));else showProfileActions(item);
    }
    private void deleteSelected(){
        if(!canChoose()||adapter==null||displayed==null)return;
        List<Profile> chosen=new ArrayList<>(),others=new ArrayList<>();
        for(int i:adapter.matchingIndices()){
            Profile profile=displayed.get(i);
            (exportSelection.contains(profile)?chosen:others).add(profile);
        }
        new AlertDialog.Builder(this).setTitle("Удалить серверы")
            .setItems(new String[]{"Удалить выбранные ("+chosen.size()+")","Удалить остальные ("+others.size()+")"},
                (d,w)->confirmScopedDelete(w==0?chosen:others,w==0))
            .setNegativeButton("Отмена",null).show();
    }
    private void confirmScopedDelete(List<Profile> targets,boolean chosen){
        final List<Profile> removable=new ArrayList<>(targets);removable.removeIf(app::isBuiltinProfile);
        if(removable.isEmpty()){if(!targets.isEmpty())importNotice("Встроенные серверы нельзя удалить");return;}
        if(!canChoose())return;
        new AlertDialog.Builder(this).setTitle(chosen?"Удалить выбранные серверы?":"Удалить остальные серверы?")
            .setMessage("Серверов: "+removable.size()+". Встроенные серверы сохранятся. Резервная копия будет сохранена."
                +(app.state==State.ACTIVE?" Активный VPN будет отключён.":""))
            .setNegativeButton("Отмена",null).setPositiveButton("Удалить",(d,w)->{
                if(!canChoose())return;
                boolean active=app.state==State.ACTIVE;
                if(app.queueSelectedDelete(removable)){clearExportSelection();if(active)disconnect();}
            }).show();
    }
    private void exportSelected(){
        if(!canExport())return;
        // Resolve the current list again; never substitute an unselected profile.
        List<Profile> selected=exportSelection.snapshot(app.profiles);
        if(selected.isEmpty()){
            exportSelection.retain(app.profiles);updateSelectionBar();adapter.notifyDataSetChanged();
            importNotice("Нажмите и удерживайте сервер, чтобы выбрать его");
            return;
        }
        exportSnapshot(ScanPolicy.serialize(selected),"igla-vpn-selected.txt");
    }

    private void showExport() {
        if(!canExport()) return;
        List<Profile> all=app.subscriptionProfiles(sourceFilter);
        if(app.subscriptionType(sourceFilter)!=NodeType.VPN){
            new AlertDialog.Builder(this).setTitle("Экспорт").setItems(new String[]{"Все в списке ("+all.size()+")","Выбранные ("+exportSelection.count()+")"},(d,i)->{if(i==1)exportSelected();else if(!all.isEmpty())exportSnapshot(ScanPolicy.serialize(all),"igla-nodes.txt");}).setNegativeButton("Отмена",null).show();return;
        }
        int verified=0;for(Profile profile:all)if(app.isVerified(profile))verified++;
        String[] labels={"Экспортировать проверенные ("+verified+")","Экспортировать все ("+all.size()+")",
                "Экспортировать выбранные ("+exportSelection.count()+")"};
        new AlertDialog.Builder(this).setTitle("Экспорт серверов")
                .setItems(labels,(dialog,which)->{
                    if(!canExport()) return;
                    if(which==2){exportSelected();return;}
                    List<Profile> current=app.subscriptionProfiles(sourceFilter);
                    if(which==0)current.removeIf(profile->!app.isVerified(profile));
                    String snapshot=ScanPolicy.serialize(current);
                    if(snapshot.isEmpty()) {
                        new AlertDialog.Builder(this).setTitle("Нет проверенных серверов")
                            .setMessage("Проверенными считаются только серверы с успешной задержкой и замером скорости. Экспортируются только серверы, прошедшие оба порога. Последний результат: "+app.detail)
                            .setPositiveButton("OK",null).show();
                        return;
                    }
                    exportSnapshot(snapshot,which==0?"igla-vpn-verified.txt":"igla-vpn-all.txt");
                }).setNegativeButton("Отмена",null).show();
    }

    private void exportSnapshot(String snapshot,String filename) {
        new AlertDialog.Builder(this).setTitle("Экспорт · содержит пароли и ключи")
                .setItems(new String[]{"Сохранить TXT","Копировать в буфер"},(dialog,which)->{
                    if(which==1) {
                        copySensitiveProfileText(snapshot);
                    } else {
                        app.pendingExport=snapshot;
                        Intent intent=new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                                .setType("text/plain").putExtra(Intent.EXTRA_TITLE,filename);
                        try { startActivityForResult(intent,EXPORT); }
                        catch(RuntimeException e) { app.pendingExport=null; importNotice("Не удалось открыть сохранение"); }
                    }
                }).setNegativeButton("Отмена",null).show();
    }

    private void saveExport(Intent data) {
        String snapshot=app.pendingExport; app.pendingExport=null;
        if (data==null || data.getData()==null || snapshot==null) return;
        android.net.Uri uri=data.getData();
        new Thread(() -> {
            boolean ok=false;
            try (java.io.OutputStream out=getContentResolver().openOutputStream(uri,"wt")) {
                if (out==null) throw new java.io.IOException("output unavailable");
                out.write(snapshot.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                ok=true;
            } catch (Exception ignored) { }
            final boolean success=ok;
            runOnUiThread(() -> importNotice( success ? "Конфигурации сохранены" : "Не удалось сохранить файл"));
        },"config-export").start();
    }

    private boolean canChoose() { return !app.byeDpiMode&&!GatewaySharingService.blocksVpn(this)&&!app.importing && (app.state == State.IDLE || app.state == State.ACTIVE); }

    @Override protected void onSaveInstanceState(Bundle out) {
        out.putBoolean("checkOnly", checkOnly);
        out.putBoolean("scanPending", scanPending);
        out.putBoolean("scanResume",scanResume);
        out.putBoolean("autoPending",autoPending);
        out.putDouble("scanMinimum", scanMinimum);
        out.putLong("scanMaxPing",scanMaxPing);
        out.putBoolean("scanThroughTun",scanThroughTun);
        out.putBoolean("scanByeDpi",scanByeDpi);
        out.putInt("scanHttpsSeconds",scanTimeouts.https);out.putInt("scanSpeedSeconds",scanTimeouts.speed);
        out.putBoolean("scanDeleteBad",scanDeleteBad);
        out.putString("pendingScanEngine",pendingScanEngine);
        out.putBoolean("scanAfterStop",scanAfterStop);
        out.putInt("serverPage",serverPage);
        out.putString("protocolFilter",protocolFilter);out.putString("securityFilter",securityFilter);out.putString("transportFilter",transportFilter);out.putString("flowFilter",flowFilter);out.putString("byeDpiFilter",byeDpiFilter);
        if(screen==1&&exportSelection.active())out.putStringArrayList("exportSelection",exportSelection.save());
        out.putInt("modeSettingsTab",modeSettingsTab);
        out.putInt("screen",screen);out.putString("categoryFilter",categoryFilter);out.putString("sourceFilter",sourceFilter);
        super.onSaveInstanceState(out);
    }

    private boolean countryOfferStarted;
    private android.net.Network countryOfferNetwork(){
        if(!BuildConfig.SINGLE_APK_TUN||app.state!=State.IDLE||app.checking||app.importing)return null;
        android.net.ConnectivityManager cm=getSystemService(android.net.ConnectivityManager.class);
        if(cm==null)return null;
        android.net.Network network=cm.getActiveNetwork();
        android.net.NetworkCapabilities caps=network==null?null:cm.getNetworkCapabilities(network);
        return caps!=null&&caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
                &&caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                &&!caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)?network:null;
    }
    private void offerCountryRouting(){
        if(countryOfferStarted||!resumed||!hasWindowFocus())return;
        android.net.Network network=countryOfferNetwork();
        if(network==null)return;
        countryOfferStarted=true;
        new Thread(()->{
            String code=CountryRouting.lookup(network);
            String title=CountryRouting.question(code);
            if(title.isEmpty())return;
            runOnUiThread(()->{
                if(!resumed||isFinishing()||isDestroyed()||!hasWindowFocus()||!network.equals(countryOfferNetwork()))return;
                SettingsRepository repo=new SettingsRepository(this);
                try {
                    RoutingSettings before=repo.routing();
                    String snapshot=before.serialize();
                    if(code.equals(getPreferences(MODE_PRIVATE).getString("country_offer_answered","")))return;
                    LinearLayout form=box(true);form.setPadding(dp(24),dp(8),dp(24),dp(8));
                    TextView info=text("Предлагаем загрузить правила маршрутизации для этой страны. Это заменит текущий список правил; остальные настройки сохранятся.",15,INK,false);
                    info.setSingleLine(false);form.addView(info);
                    CheckBox blocked=new CheckBox(this);blocked.setText("Только заблокированные ресурсы");form.addView(blocked);
                    new AlertDialog.Builder(this).setTitle(title).setView(form)
                        .setNegativeButton("Нет",(d,w)->getPreferences(MODE_PRIVATE).edit().putString("country_offer_answered",code).apply())
                        .setPositiveButton("Да",(d,w)->{
                            try{
                                if(!network.equals(countryOfferNetwork())||!snapshot.equals(repo.routing().serialize()))
                                    throw new IllegalStateException("Сеть или настройки изменились. Выберите страну в маршрутизации.");
                                RoutingSettings.Mode next=CountryRouting.manualForCountry(code,blocked.isChecked());
                                if(before.mode!=next||!before.countryRulesLoaded)repo.saveRouting(before.loadCountry(next));
                                getPreferences(MODE_PRIVATE).edit().putString("country_offer_answered",code).apply();
                                importNotice("Правила маршрутизации сохранены");
                                app.refresh();
                            }catch(Exception e){new AlertDialog.Builder(this).setTitle("Маршрутизация").setMessage(e.getMessage()).setPositiveButton("Закрыть",null).show();}
                        }).show();
                }catch(Exception ignored){}
            });
        },"country-offer").start();
    }

    @Override protected void onResume() {
        super.onResume();
        resumed = true;
        themeHandler.removeCallbacks(themeTick);
        themeHandler.post(themeTick);
        GatewaySharingService.maybeRecover(this);
        app.listener = this::render;
        render();
        if(canResetVpnSettings()&&ByeDpiScanner.available(this))ByeDpiCatalog.refresh(this,false,null);
        offerCountryRouting();
    }

    @Override public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if(hasFocus&&app!=null)offerCountryRouting();
    }

    @Override protected void onPause() {
        finishProfileDrag(false);dragGesture=false;
        if(byeDpiDialog!=null)byeDpiDialog.dismiss();
        resumed = false;
        if(brandLogo!=null)brandLogo.setRunning(false);
        themeHandler.removeCallbacks(themeTick);
        themeHandler.removeCallbacks(gatewayWaitTick);gatewayPreparing=false;
        app.listener = null;
        super.onPause();
    }

    private String geoUpdateStatus(){
        GeoUpdatePolicy p=GeoUpdateWorker.policy(this);
        String mode=p.schedule.enabled()?"Автообновление: каждые "+p.schedule.hours()+" ч"+(p.schedule.wifiOnly?", только Wi-Fi":""):"Автообновление отключено";
        if(p.lastSuccess>0)mode+="\nПоследняя проверка: "+java.text.DateFormat.getDateTimeInstance().format(new java.util.Date(p.lastSuccess));
        if(!p.result.isEmpty())mode+="\n"+p.result;
        return mode;
    }
    private void showGeoUpdateSettings(TextView status){
        GeoUpdatePolicy p=GeoUpdateWorker.policy(this);
        LinearLayout form=box(true);form.setPadding(dp(20),dp(8),dp(20),dp(8));
        android.widget.Spinner hours=new android.widget.Spinner(this);
        int[] choices={0,6,12,24,48,168};
        hours.setAdapter(new android.widget.ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,
            new String[]{"Выключено","6 часов","12 часов","24 часа","48 часов","7 дней"}));
        for(int i=0;i<choices.length;i++)if(choices[i]==p.schedule.choiceHours)hours.setSelection(i);
        hours.setTag("geo-update-interval");form.addView(hours);
        android.widget.CheckBox wifi=new android.widget.CheckBox(this);wifi.setText("Только Wi-Fi");wifi.setChecked(p.schedule.wifiOnly);form.addView(wifi);
        android.widget.CheckBox consent=new android.widget.CheckBox(this);
        consent.setText("Разрешаю прямую загрузку каталога и геобаз с GitHub без VPN");consent.setChecked(p.schedule.directAllowed);
        consent.setTag("geo-update-consent");form.addView(consent);
        form.addView(text("Отдельно от настроек подписок. Проверка SHA-256 всего комплекта; предыдущая версия сохраняется. Android может отложить фоновую задачу. Новые данные используются при следующем подключении.",13,MUTED,false));
        styleForm(form);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Автообновление геобаз").setView(form)
            .setNegativeButton("Отмена",null).setPositiveButton("Сохранить",null).create();
        dialog.setOnShowListener(d->dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            int h=choices[hours.getSelectedItemPosition()];
            if(h!=0&&!consent.isChecked()){importNotice("Требуется согласие на прямую загрузку");return;}
            if(!GeoUpdateWorker.configure(this,h,wifi.isChecked(),consent.isChecked())){
                importNotice("Не удалось настроить обновление");return;
            }
            status.setText(geoUpdateStatus());dialog.dismiss();
        }));
        dialog.show();
    }

    private String name(int index) { return adapter.names.get(index); }

    private boolean connectionPending(State state){
        return state==State.PERMISSION||state==State.STARTING||state==State.SWITCHING;
    }
    private boolean suppressScanConnectionNotice;
    private void renderConnectionNotice(State previous,State current){
        if(scanPending||scanAfterStop||current==State.SCANNING||previous==State.SCANNING) suppressScanConnectionNotice=true;
        if(suppressScanConnectionNotice){
            if(current==State.IDLE&&!scanPending&&!scanAfterStop)suppressScanConnectionNotice=false;
            return;
        }
        if(previous==current)return;
        String message=null;
        if(connectionPending(current)){message="Подключение к серверу…";}
        else if(current==State.ACTIVE){message="VPN подключён";}
        else if(current==State.STOPPING){message="Отключение VPN…";}
        else if(current==State.IDLE&&(connectionPending(previous)||previous==State.STOPPING||previous==State.ACTIVE)){
            message=app.connectionFailed?"Ошибка подключения: "+app.detail:connectionPending(previous)?"Подключение отменено":"VPN отключён";
        }
        if(message==null)return;
        importNotice(message);
    }

    private void render() {
        updateRoutingNavigation();
        if(draggedProfile!=null&&!canContinueServerDrag())finishProfileDrag(false);
        if(scanAfterStop && resumed && app.state==State.IDLE) {
            scanAfterStop=false;
            if(!app.profiles.isEmpty()) { requestVpn(); return; }
            scanPending=false;
        }
        if (displayed != app.profiles) {
            displayed = app.profiles;
            exportSelection.retain(displayed);
            adapter.names.clear();
            adapter.names.addAll(ProfileList.names(displayed));
            adapter.addressNames.clear();adapter.addressNames.addAll(ProfileList.endpoints(displayed));
            if(!categoryFilter.isEmpty()&&!groupingNames().stream().anyMatch(n->ProfileList.groupKey(n).equals(categoryFilter)))categoryFilter="";
            byeDpiCompatibility.clear();
            renderSources();
            adapter.rebuild();
        }else renderSources();
        if(screen==1)renderCategories();
        boolean scanStateChanged=(lastRenderedState==State.SCANNING)!=(app.state==State.SCANNING);
        renderConnectionNotice(lastRenderedState,app.state);
        lastRenderedState=app.state;
        updateSelectionBar();
        brandLogo.setRunning(RatMotionPolicy.running(app.state.name(),app.checking,resumed));
        brandLogo.setColor(app.state==State.ACTIVE?INK:MUTED);
        brandLogo.setContentDescription(app.state==State.SCANNING?"Остановить проверку серверов":
                app.state==State.STARTING||app.state==State.SWITCHING?"Отменить подключение VPN":
                app.state==State.ACTIVE?"Отключить VPN":"Подключить VPN");
        boolean connected = app.active >= 0;
        boolean idle = app.state == State.IDLE;
        boolean empty = displayed.isEmpty();
        boolean same = connected && app.selected == app.active;
        boolean stopping = app.state == State.STOPPING;
        boolean canStop = app.state==State.ACTIVE || app.state==State.STARTING || app.state==State.SWITCHING;
        if(transparentShare!=null){
            boolean gb=GatewaySharingService.busy,gr=GatewaySharingService.ready;
            transparentShare.setText(gatewayPreparing?"Проверка активного VPN…":gr?"Раздача VPN · выключить":gb?"Раздача · остановить":GatewaySharingPolicy.validType(GatewaySharingService.pendingType(this))?"Восстановить Gateway":"Раздача VPN · включить");
            transparentShare.setTextColor(gr?palette.onAccent:MINT);transparentShare.setBackground(shape(gr?MINT:SELECTED,14,0));
            String gs=GatewaySharingService.status;long up=GatewayTrafficGraph.number(gs,"uploadBps"),down=GatewayTrafficGraph.number(gs,"downloadBps");
            String clients=GatewayTunPolicy.field(gs,"clients");
            transparentShare.setEnabled(!app.specialVpn()&&!gatewayPreparing);
            gatewayTraffic.setText(gatewayPreparing?GatewayAttachedSession.lastCaptureStatus:gr?"↓ "+GatewayTrafficGraph.rate(down)+"   ↑ "+GatewayTrafficGraph.rate(up)+"   ·   Клиенты: "+(clients==null||"-1".equals(clients)?"—":clients):gb?"Подготовка / остановка · "+GatewaySharingService.phoneStatus:app.state==State.ACTIVE?((gs.startsWith("FAIL")||gs.contains("FAIL_SHARING"))?gs:app.attachedSession!=null?"Wi-Fi / USB · "+app.activeEngine:"Gateway · "+GatewayAttachedSession.lastCaptureStatus):"Wi-Fi / USB · сначала подключите VPN");
            gatewayGraph.setVisibility(gr?View.VISIBLE:View.GONE);if(gr)gatewayGraph.sample(down,up);else gatewayGraph.reset();
            homeGatewayTotal.setText("Трафик раздачи за сеанс: ↓ "+IglaUiPolicy.bytes(GatewayTrafficGraph.number(gs,"downloadBytes"))+"  ↑ "+IglaUiPolicy.bytes(GatewayTrafficGraph.number(gs,"uploadBytes")));
        }
        ShareGateway gateway=app.shareGateway;
        share.setText(gateway!=null&&gateway.running()?"Раздача VPN · включена":"Раздача VPN");
        share.setEnabled(!app.specialVpn()&&BuildConfig.SINGLE_APK_TUN&&app.state==State.ACTIVE);
        share.setAlpha(share.isEnabled()?1:.5f);
        landscape.setActive(connected||app.state==State.ACTIVE);
        boolean powerStop=app.state==State.ACTIVE||app.state==State.STARTING||app.state==State.SWITCHING||app.state==State.STOPPING;
        PowerMotionPolicy.Phase phase=PowerMotionPolicy.phase(app.state.name());
        power.setPhase(phase);power.setConnectionFailed(idle&&app.connectionFailed);
        power.setContentDescription(app.systemAlwaysOn?"Системные настройки VPN":phase==PowerMotionPolicy.Phase.CONNECTING?(powerStop?"Подключение VPN, отменить":"Ожидание разрешения VPN"):phase==PowerMotionPolicy.Phase.DISCONNECTING?"Отключение VPN":powerStop?"Отключить VPN":"Подключить VPN");
        power.setEnabled(app.systemAlwaysOn||powerStop||idle&&canPowerConnect()&&canChoose()&&!app.checking);
        power.setAlpha(power.isEnabled()?1f:.55f);

        ConnectionMode wanted=ConnectionMode.read(this);
        boolean whitelist=ConnectionMode.whitelistEnabled(this);int activeTab=activeModeSettings();
        boolean noVpn=ConnectionMode.noVpnEnabled(this);
        updateVpnByeDpiSwitch();
        navServers.setVisibility(noVpn?View.GONE:View.VISIBLE);
        navServers.setEnabled(serverListAvailable());navServers.setAlpha(navServers.isEnabled()?1f:.45f);
        if(noVpn&&screen==1)showScreen(0);
        boolean serverNeeded=wanted.vpnEnabled();
        homeServerCard.setVisibility(noVpn?View.GONE:View.VISIBLE);
        homeServerCard.setEnabled(serverNeeded);homeServerCard.setClickable(serverNeeded);
        homeServerCard.setAlpha(serverNeeded?1f:.45f);
        refreshHomeProfileSelectors();
        if(screen==3&&routingProfileSelectors!=null)refreshProfileSelectors(routingProfileSelectors,routingProfileUse);
        ByeDpiUdpPolicy udp=ByeDpiUdpPolicy.read(ByeDpiCatalog.prefs(this));
        int modeProfile=connected?app.active:app.selected;
        boolean combinedUdp=wanted==ConnectionMode.COMBINED&&modeProfile>=0&&modeProfile<displayed.size()
                &&ChainSettings.udpExit(displayed.get(modeProfile));
        modeInfo.setVisibility(whitelist||wanted.localSession()||wanted==ConnectionMode.HYBRID||combinedUdp?View.VISIBLE:View.GONE);
        ByeDpiUdpPolicy localUdp=udp==ByeDpiUdpPolicy.VPN||(wanted==ConnectionMode.DIRECT&&udp==ByeDpiUdpPolicy.BYEDPI)?ByeDpiUdpPolicy.BLOCK:udp;
        modeInfo.setText(wanted.localRouted()?"VPN-правила блокируются · UDP: "+localUdp.label:wanted==ConnectionMode.HYBRID?"TCP: по маршрутизации · UDP: "+udp.label:combinedUdp?"только vpn":"TCP: ByeDPI (реальный IP). UDP: "+udp.label+(udp==ByeDpiUdpPolicy.BYEDPI?" (реальный IP)":""));
        if(noVpn){
            ByeDpiUdpPolicy effective=ByeDpiUdpPolicy.effectiveNoVpn(ByeDpiCatalog.prefs(this),new SettingsRepository(this).connection().allowUdp,wanted==ConnectionMode.LOCAL_DPI,!"off".equals(RelaySettings.localMode(this)));
            modeInfo.setText("noVPN · без удалённого VPN-сервера · "+(wanted==ConnectionMode.LOCAL_DPI?"ByeDPI":"Direct")+" · UDP: "+(effective==ByeDpiUdpPolicy.VPN?"Релей (если поддерживает UDP)":effective.label));
        }
        if(whitelist)modeInfo.setText(wanted.localRouted()?"Белые списки · локальный TUN · "+("off".equals(RelaySettings.localMode(this))?"VPN-правила блокируются":"VPN-правила через "+localRelayLabel())+" · UDP: "+(udp==ByeDpiUdpPolicy.VPN&&localRelayUdp()?RelaySettings.label(RelaySettings.localMode(this))+" (если разрешён UDP)":localUdp.label):"Белые списки · VPN-сервер · отдельный профиль транспорта и DNS");
        if(app.state==State.ACTIVE&&app.byeDpiMode&&app.byeDpiUdpNoticePending&&resumed){
            app.byeDpiUdpNoticePending=false;themeHandler.removeCallbacks(hideUdpNotice);
            udpNotice.setVisibility(View.VISIBLE);themeHandler.postDelayed(hideUdpNotice,4000L);
        }else if(app.state!=State.ACTIVE){themeHandler.removeCallbacks(hideUdpNotice);hideUdpNotice.run();}
        String headline=app.state==State.ACTIVE?"Подключён":
            app.state==State.PERMISSION||app.state==State.STARTING||app.state==State.SWITCHING?"Подключение…":"VPN отключён";
        status.setText(headline);status.setContentDescription(headline);
        boolean pending=app.state==State.PERMISSION || app.state==State.STARTING || app.state==State.SWITCHING;
        heroName.setText(pending && !empty ? name(app.selected) : connected ? name(app.active)+" · "+app.activeEngine : empty ? "Добавьте подписку или профиль" : name(app.selected));
        int current=pending?app.selected:connected?app.active:app.selected;
        boolean validIndex=!noVpn&&current>=0&&current<displayed.size()&&NodeType.vpn(displayed.get(current));
        homeServer.setText(validIndex?name(current)+"  ›":"Добавьте сервер  ›");
        boolean homeInsecure=validIndex&&Hy2TlsPolicy.INSECURE.equals(app.engines.hy2Trust(displayed.get(current)).mode);
        homeProtocol.setText(validIndex?XrayConfig.connectionLabel(displayed.get(current))+(connected?" · "+app.activeEngine:"")+(homeInsecure?" · TLS без проверки":""):"—");
        homeProtocol.setTextColor(homeInsecure?PEACH:INK);
        Long ms=validIndex?app.latency.get(current):null;Double speed=validIndex?app.connectedSpeeds.get(current):null;
        boolean savedHome=false;
        if(validIndex){
            SavedServerTests saved=app.savedTests(displayed.get(current));
            if(ms==null&&saved.httpsMs()!=null){ms=saved.httpsMs();savedHome=true;}
            if(speed==null&&saved.mbps()!=null){speed=saved.mbps();savedHome=true;}
        }
        long tcp=validIndex?app.tcpLatency(displayed.get(current)):-1;
        homeMeasured.setText("TCP: "+(tcp>=0?tcp+" мс":"—")+" · HTTPS: "+(ms!=null&&ms>=0?ms+" мс":"—")+" · "+(speed!=null&&speed>0?TunTraffic.speedLabel(speed):"Скорость —")+(savedHome?" · сохранено":""));
        if(app.byeDpiMode){
            heroName.setText(app.specialVpnLabel());
            homeServer.setText(wanted.localRouted()?"VPN отключён":udp==ByeDpiUdpPolicy.VPN&&validIndex?name(current)+" · только UDP  ›":"Локальный прокси");
            homeProtocol.setText(app.specialVpnLabel()+(app.byeDpiMode&&!app.activeEngine.isEmpty()?" · "+app.activeEngine:""));
            homeProtocol.setTextColor(INK);homeMeasured.setText(app.awgLatency>=0?"HTTPS: "+app.awgLatency+" мс":"HTTPS: —");
        }
        if(noVpn&&!app.byeDpiMode){
            heroName.setText("noVPN / ByeDPI");
            homeProtocol.setText(wanted==ConnectionMode.LOCAL_DPI?"Локальный TUN · ByeDPI":"Локальный TUN · Direct");
            homeMeasured.setText("Нет измерений");
        }
        if(!wanted.vpnEnabled()&&!app.byeDpiMode)homeServer.setText(serverNeeded?"Сервер для UDP  ›":"VPN-сервер не используется");
        homeSpeed.setVisibility(app.state==State.ACTIVE&&!app.byeDpiMode?View.VISIBLE:View.GONE);
        homeSpeed.setText(app.speedChecking?"Отменить замер":"Проверить скорость");
        homeSpeed.setEnabled(app.state==State.ACTIVE&&app.active>=0);
        homeStatus.setText((app.state==State.STARTING||app.state==State.SWITCHING||app.state==State.STOPPING?app.detail:app.report.isEmpty()?app.detail:app.report).replaceAll("\\s*\\n\\s*"," · "));
        scan.setText(app.state == State.SCANNING ? "Стоп" : "Проверить все");
        scan.setVisibility(app.subscriptionType(sourceFilter)==NodeType.VPN||app.state==State.SCANNING?View.VISIBLE:View.GONE);
        scan.setEnabled(!app.systemAlwaysOn&&(app.state == State.SCANNING || (wanted.vpnEnabled()&&canChoose() && !empty && !app.checking)));
        scan.setAlpha(scan.isEnabled() ? 1 : .5f);
        load.setEnabled(true);load.setAlpha(1f);
        // Do not disable the ListView: that also disables touch scrolling.
        // Guard actions independently while the service is busy.
        if(!servers.isEnabled()) servers.setEnabled(true);
        filter.setVisibility(View.VISIBLE);
        java.util.Set<String> selectedProtocols=ServerFilters.values(protocolFilter);
        String protocolName=selectedProtocols.isEmpty()?"все":selectedProtocols.size()>1?"выбрано "+selectedProtocols.size():protocolFilter.equals("ss")?"Shadowsocks":protocolFilter.toUpperCase(Locale.ROOT);
        int extraFilters=(securityFilter.isEmpty()?0:1)+(transportFilter.isEmpty()?0:1)+(flowFilter.isEmpty()?0:1)+(byeDpiFilter.isEmpty()?0:1);
        protocolChoice.setText("Тип: "+protocolName+(extraFilters>0?" +"+extraFilters:"")+" ▾");
        protocolChoice.setContentDescription("Тип протокола: "+protocolName);
        protocolChoice.setEnabled(true);
        engineChoice.setText("Ядро: "+EngineManager.label(noVpn?app.engines.noVpnMode():app.engines.mode())+"  ▾");
        engineChoice.setEnabled(canChooseEngine());
        engineChoice.setAlpha(engineChoice.isEnabled()?1f:.55f);
        boolean scanning=app.state==State.SCANNING;
        int done=app.scanProgressDone(),total=app.scanProgressTotal();
        // The weighted ListView takes back the space when the status is hidden.
        // Keep the full scan panel until the scan actually stops; idle (including
        // a saved/resumable scan) only needs the action row.
        boolean importBusy=app.importing||readingImportFile;
        if(wasImporting&&!app.importing){String result=app.state==State.ACTIVE?app.report:app.detail;if(result!=null&&!result.isEmpty()&&!"Выберите список для импорта".equals(result))importNotice(result);}
        wasImporting=app.importing;
        boolean scanStatus=scanning||(stopping&&!scanProgressBar.isIndeterminate()&&scanProgressBar.getVisibility()==View.VISIBLE);
        boolean showStatus=scanStatus||connected||pending||stopping||app.specialVpn();
        summary.setVisibility(showStatus?View.VISIBLE:View.GONE);
        report.setTextColor(app.unconfirmed ? PEACH : MUTED);
        report.setMinLines(scanStatus?4:1);report.setMaxLines(4);
        scanProgressBar.setIndeterminate(importBusy&&!scanStatus);
        if(scanStatus){
            report.setVisibility(View.VISIBLE);
            int percent=total>0?(int)Math.min(100,(long)done*100/total):0;
            SpannableStringBuilder heading=new SpannableStringBuilder(scanning?"Проверка серверов · ":stopping?"Остановка проверки · ":"Результат проверки · ");
            appendStatusValue(heading,done+"/"+total+" · "+percent+"%",BLUE);
            summary.setText(heading);
            SpannableStringBuilder details=coloredScanMetrics(app.detail);
            if(scanning||stopping){
                if(details.length()>0)details.append("\n");
                details.append("Рабочих: ");appendStatusValue(details,String.valueOf(app.scanProgressGood()),palette.light?0xff216e43:0xff71dfaa);
                details.append(" · Удалено: ");appendStatusValue(details,String.valueOf(app.checkpointRemoved()),PEACH);
                details.append("\nТрафик: ");appendStatusValue(details,app.scanPayloadLabel(),BLUE);
            }
            report.setText(details);
            scanProgressBar.setProgress(total>0?(int)Math.min(1000,(long)done*1000/total):0);
            scanProgressBar.setContentDescription("Проверено "+done+" из "+total+", "+percent+"%");
            scanProgressBar.setVisibility(View.VISIBLE);
        }else{
            scanProgressBar.setVisibility(View.GONE);
            if(showStatus){
                summary.setText(stopping?"Отключение VPN":app.specialVpn()?app.specialVpnLabel():pending&&!empty?"Подключение · "+name(app.selected)
                        :connected?"Активен · "+name(app.active):"");
                String message=pending||stopping?app.detail:!app.report.isEmpty()?app.report:connected&&!same&&canChoose()?"Активен · "+name(app.active):app.detail;
                report.setText(coloredScanMetrics(message));
                report.setVisibility(message==null||message.trim().isEmpty()?View.GONE:View.VISIBLE);
            }else{
                summary.setText("");report.setText("");report.setVisibility(View.GONE);
            }
        }
        if(importBusy&&!scanStatus){scanProgressBar.setContentDescription(app.savingSubscription?"Сохранение подписки":"Импорт серверов");scanProgressBar.setVisibility(View.VISIBLE);}
        stop.setText(app.systemAlwaysOn?"Настройки VPN":"Отключить VPN");
        stop.setEnabled(!stopping && (canStop||app.systemAlwaysOn));
        stop.setAlpha(stop.isEnabled()?1:.45f);
        if(!scanning)lastScanFocus="";
        if(scanning&&scanStateChanged&&screen!=1){showScreen(1);return;}
        if(screen==1&&scanning)focusScanItem();
        if(screen==1){
            if(latencySort!=0&&app.state!=State.SCANNING)adapter.rebuild();
            else if(scanStateChanged)adapter.notifyDataSetChanged();
            adapter.refreshVisibleRows();
        }
        if(resumed&&idle&&app.pendingByeDpiComparisonReport!=null){
            String comparison=app.pendingByeDpiComparisonReport;
            app.pendingByeDpiComparisonReport=null;
            new AlertDialog.Builder(this).setTitle("Сравнение ByeDPI").setMessage(comparison)
                .setPositiveButton("Закрыть",null).setNeutralButton("Журнал",(d,w)->showJournal()).show();
        }
        // The home button and server rows share the VPN lifecycle.
        maybeOfferHy2();
    }

    private void maybeOfferHy2(){
        if(!resumed||showingHy2Offer||app.state!=State.IDLE||app.systemAlwaysOn||app.importing||app.checking||app.speedChecking
            ||GatewaySharingService.blocksVpn(this))return;
        Profile single=app.hy2ConnectOffer;
        app.hy2ConnectOffer=null;
        if(app.hy2OfferEligible(single)){
            showingHy2Offer=true;
            AlertDialog dialog=new AlertDialog.Builder(this).setTitle("HY2 · ошибка сертификата")
                .setMessage(ProfileList.displayName(single)+"\n\nСертификат сервера не прошёл проверку. Без неё шифрование сохраняется, но возможна подмена сервера и перехват данных. Разрешение действует только для этого сервера через sing-box."
                    +(EngineManager.XRAY.equals(app.engines.mode())?"\nДля подключения будет выбран sing-box.":""))
                .setNegativeButton("Отмена",null)
                .setNeutralButton("Отпечаток",(d,w)->showHy2Trust(single))
                .setPositiveButton("Без проверки · подключить",(d,w)->{
                    if(!resumed||!canEditHy2(single)||!app.hy2OfferEligible(single))return;
                    if(!app.saveHy2Trust(single,Hy2TlsPolicy.of(Hy2TlsPolicy.INSECURE,""))){
                        importNotice("Не удалось сохранить TLS-политику");return;
                    }
                    if(EngineManager.XRAY.equals(app.engines.mode()))app.engines.mode(EngineManager.SING);
                    int index=app.profiles.indexOf(single);
                    if(index>=0){app.select(index);showScreen(0);checkOnly=false;scanPending=false;autoPending=false;requestVpn();}
                }).create();
            dialog.setOnDismissListener(d->showingHy2Offer=false);
            dialog.show();return;
        }
        if(!app.hy2ScanOfferReady)return;
        List<Profile> failed=app.takeHy2ScanOffer();
        if(failed.isEmpty()||!app.hy2RetryAvailable())return;
        String[] names=new String[failed.size()];boolean[] chosen=new boolean[failed.size()];
        for(int i=0;i<failed.size();i++){names[i]=ProfileList.displayName(failed.get(i));chosen[i]=true;}
        showingHy2Offer=true;
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("HY2 · сертификат не проверен ("+failed.size()+")")
            .setMultiChoiceItems(names,chosen,(d,i,checked)->chosen[i]=checked)
            .setNegativeButton("Отмена",null)
            .setPositiveButton("Повторить выбранные",null)
            .create();
        dialog.setOnDismissListener(d->showingHy2Offer=false);
        dialog.setOnShowListener(v->dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(b->{
            List<Profile> selected=new ArrayList<>();
            for(int i=0;i<failed.size();i++)if(chosen[i])selected.add(failed.get(i));
            if(selected.isEmpty())return;
            new AlertDialog.Builder(this).setTitle("Разрешить для "+selected.size()+" HY2-серверов?")
                .setMessage("Проверка подлинности выбранных VPN-серверов будет отключена в sing-box. Возможна подмена сервера и перехват данных. Остальные серверы и настройки TLS не изменятся. Разрешение запоминается локально; повторная проверка затронет только выбранные серверы.")
                .setNegativeButton("Отмена",null)
                .setPositiveButton("Разрешить и проверить",(d,w)->{
                    ScanCheckpoint saved=app.hy2RetryCheckpoint();
                    if(!resumed||!canChoose()||app.systemAlwaysOn||saved==null||!app.allowHy2Retry(selected)){
                        importNotice("Список, сеть или настройки изменились");return;
                    }
                    scanMinimum=saved.minimum;scanMaxPing=saved.maxPing;scanThroughTun=saved.throughTun;scanByeDpi=saved.byeDpi;
                    scanDeleteBad=saved.deleteBad;scanTimeouts=saved.timeouts;
                    pendingScanEngine=saved.engine;scanResume=true;scanPending=true;checkOnly=false;autoPending=false;
                    dialog.dismiss();requestVpn();
                }).show();
        }));
        dialog.show();
    }

    private void appendStatusValue(SpannableStringBuilder out,String value,int color){
        int start=out.length();out.append(value);
        if(out.length()>start){
            out.setSpan(new android.text.style.ForegroundColorSpan(color),start,out.length(),Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            out.setSpan(new android.text.style.StyleSpan(Typeface.BOLD),start,out.length(),Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
    }
    private SpannableStringBuilder coloredScanMetrics(String value){
        SpannableStringBuilder out=new SpannableStringBuilder(value==null?"":value);
        java.util.regex.Matcher metrics=java.util.regex.Pattern.compile("\\d+/\\d+|\\d+(?:[.,]\\d+)?\\s*(?:Мбит/с|мс|МиБ|КиБ|%)").matcher(out);
        while(metrics.find()){
            out.setSpan(new android.text.style.ForegroundColorSpan(BLUE),metrics.start(),metrics.end(),Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            out.setSpan(new android.text.style.StyleSpan(Typeface.BOLD),metrics.start(),metrics.end(),Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
        java.util.regex.Matcher counts=java.util.regex.Pattern.compile("(?i)(рабочих|удалено|не прошли в этом проходе|не подтверждено|для экспорта)\\s+(\\d+)").matcher(out);
        while(counts.find()){
            String label=counts.group(1).toLowerCase(Locale.ROOT);
            int color=label.equals("рабочих")||label.equals("для экспорта")?(palette.light?0xff216e43:0xff71dfaa):PEACH;
            out.setSpan(new android.text.style.ForegroundColorSpan(color),counts.start(2),counts.end(2),Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            out.setSpan(new android.text.style.StyleSpan(Typeface.BOLD),counts.start(2),counts.end(2),Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
        return out;
    }

    private void markScanInteraction(){
        lastUserInteraction=android.os.SystemClock.uptimeMillis();
        themeHandler.removeCallbacks(resumeScanFollow);
        themeHandler.postDelayed(resumeScanFollow,SCAN_FOLLOW_IDLE_MS);
    }
    private void focusScanItem(){
        if(displayed==null||adapter==null||userTouchActive||userListScrolling||draggedProfile!=null||exportSelection.active())return;
        if(android.os.SystemClock.uptimeMillis()-lastUserInteraction<SCAN_FOLLOW_IDLE_MS)return;
        if(filter!=null&&filter.hasFocus())return;
        if(app.scanSourceId!=null&&!SubscriptionSources.canonicalSource(app.scanSourceId).equals(sourceFilter)){
            sourceFilter=SubscriptionSources.canonicalSource(app.scanSourceId);categoryFilter="";serverPage=0;lastScanFocus="";
            getPreferences(MODE_PRIVATE).edit().putString("selectedSubscription",sourceFilter).apply();
            renderSources();adapter.rebuild();renderCategories();
        }
        String id=app.scanProfileId;
        if(id==null||id.equals(lastScanFocus))return;
        int index=ProfileList.indexOfIdentity(displayed,id);
        if(index<0)return;
        int ordered=adapter.allOrdered.indexOf(index);
        if(ordered>=0){
            serverPage=ordered/pageSize;adapter.collapsed.remove(groupKey(index));adapter.renderPage();
        }
        int position=adapter.indices.indexOf(index);
        if(position<0){
            categoryFilter="";protocolFilter="";securityFilter="";transportFilter="";flowFilter="";byeDpiFilter="";
            filter.setText("");adapter.collapsed.clear();adapter.rebuild();renderCategories();
            ordered=adapter.allOrdered.indexOf(index);if(ordered>=0){serverPage=ordered/pageSize;adapter.renderPage();}
            position=adapter.indices.indexOf(index);
        }
        if(position>=0){lastScanFocus=id;servers.setSelectionFromTop(Math.max(0,position-1)+servers.getHeaderViewsCount(),dp(8));}
    }
    private void renderAnnouncement(){
        if(announcementBanner==null)return;
        org.json.JSONObject values=sourceFilter.isEmpty()?null:app.subscriptionAnnouncement(sourceFilter);
        String message=values==null?"":values.optString("announce",""),url=values==null?"":values.optString("announce-url","");
        String id=sourceFilter,key=SubscriptionMetadata.hash(message+"\n"+url);
        android.content.SharedPreferences dismissed=getSharedPreferences("subscription_announcements",MODE_PRIVATE);
        boolean visible=(!message.isEmpty()||!url.isEmpty())&&!key.equals(dismissed.getString(id,""));
        String state=id+":"+key+":"+visible;
        if(state.equals(announcementKey))return;announcementKey=state;
        announcementBanner.removeAllViews();announcementBanner.setVisibility(visible?View.VISIBLE:View.GONE);if(!visible)return;
        LinearLayout row=box(false);row.setGravity(Gravity.CENTER_VERTICAL);
        TextView note=text(message.isEmpty()?"Объявление подписки":message,14,INK,false);note.setSingleLine(false);flex(row,note);
        Button close=button("×",MUTED,PANEL);close.setContentDescription("Закрыть объявление");close.setOnClickListener(v->{dismissed.edit().putString(id,key).apply();renderAnnouncement();});row.addView(close,dp(40),dp(40));announcementBanner.addView(row,-1,-2);
        if(!url.isEmpty()){Button more=button("Подробнее",BLUE,PANEL);more.setOnClickListener(v->{try{android.net.Uri uri=android.net.Uri.parse(url);if(!"https".equalsIgnoreCase(uri.getScheme())||uri.getHost()==null)return;startActivity(new Intent(Intent.ACTION_VIEW,uri));}catch(Exception e){importNotice("Не удалось открыть ссылку");}});announcementBanner.addView(more,-1,-2);}
    }
    private void renderSources(){
        renderAnnouncement();
        String revision=app.subscriptionRevision();
        // Counts depend on the live shared pool as well as membership.
        java.util.List<SubscriptionSources.Entry> entries;
        try{entries=app.subscriptionSources();}catch(RuntimeException e){return;}
        SubscriptionSources.Entry selected=sourceFilter.isEmpty()?null:SubscriptionSources.find(entries,sourceFilter);
        if(selected==null&&NodeType.view(sourceFilter)==null){sourceFilter="";getPreferences(MODE_PRIVATE).edit().remove("selectedSubscription").apply();}
        renderedSourceRevision=revision;renderedSourceFilter=sourceFilter;
        java.util.Set<String> next=app.subscriptionMembers(sourceFilter);
        int count=next.size();
        providerStatus.setText((selected==null?app.subscriptionType(sourceFilter).allLabel:selected.title)+" · "+count+"  ▾");
        subscriptionRefresh.setEnabled(selected!=null&&selected.hasSource());subscriptionDelete.setEnabled(selected!=null&&!SubscriptionSources.isSystem(selected.id));subscriptionInfo.setEnabled(selected!=null);subscriptionClear.setEnabled(selected!=null&&!SubscriptionSources.isBuiltin(selected.id));
        if(!java.util.Objects.equals(next,sourceMembers)){
            sourceMembers=next;categoriesFrom=null;categorySignature="";
            if(!categoryFilter.isEmpty()&&displayed!=null){boolean found=false;for(int i=0;i<displayed.size();i++)if(ServerImportPolicy.includes(sourceMembers,displayed.get(i))&&groupKey(i).equals(categoryFilter)){found=true;break;}if(!found)categoryFilter="";}
            if(displayed!=null)adapter.rebuild();
        }
    }
    private boolean canRefreshSource(){
        return app.state==State.IDLE&&!app.importing&&!app.checking&&!app.speedChecking&&!GatewaySharingService.blocksVpn(this);
    }
    private boolean canDownloadSubscription(){
        return canRefreshSource()||app.state==State.ACTIVE&&!app.importing&&!app.checking&&!app.speedChecking&&!GatewaySharingService.blocksVpn(this)
            &&new SubscriptionConnection(this).usesActiveVpn();
    }
    private void refreshCurrentSource(){
        if(subscriptionChangeBlocked())return;
        if(!canDownloadSubscription()){importNotice("Завершите текущие операции или выберите совместимый тип подключения");return;}
        try{
            SubscriptionSources.Entry current=sourceFilter.isEmpty()?null:SubscriptionSources.find(app.subscriptionSources(),sourceFilter);
            if(current==null){importNotice("Сначала выберите подписку");return;}
            confirmRefreshSource(current);
        }catch(RuntimeException e){importNotice("Не удалось открыть источник подписки");}
    }
    private void confirmRefreshSource(SubscriptionSources.Entry entry){
        if(subscriptionChangeBlocked())return;
        if(!entry.hasSource()){importNotice("У подписки нет источника");return;}
        new AlertDialog.Builder(this).setTitle(entry.title)
            .setMessage("Подключение: "+new SubscriptionConnection(this).mode().label+". Отсутствующие серверы будут добавлены заново, существующие не удаляются.")
            .setNegativeButton("Отмена",null).setPositiveButton("Обновить",(d,w)->{
                if(subscriptionChangeBlocked())return;
                if(!canDownloadSubscription()){importNotice("Завершите текущие операции");return;}
                showScreen(1);app.refreshSubscription(entry.id);
            }).show();
    }
    private void setIpGrouping(boolean value){
        if(groupByIp==value)return;
        groupByIp=value;categoryFilter="";categoriesFrom=null;categorySignature="";
        adapter.collapsed.clear();
        getPreferences(MODE_PRIVATE).edit().putBoolean("groupByIp",value).apply();
    }
    private List<String> groupingNames(){return groupByIp?adapter.addressNames:adapter.names;}
    private String groupKey(int index){return ProfileList.groupKey(groupingNames().get(index));}
    private void renderCategories(){
        if(categoriesFrom==displayed&&java.util.Objects.equals(lastCategoryFilter,categoryFilter))return;
        categoriesFrom=displayed;lastCategoryFilter=categoryFilter;
        java.util.List<Integer> all=app.searchProfiles(displayed,sourceFilter,"",groupByIp,"","");
        if(all==null){all=new java.util.ArrayList<>();for(int i=0;i<adapter.names.size();i++)if(ServerImportPolicy.includes(sourceMembers,displayed.get(i)))all.add(i);}
        java.util.List<ProfileList.NameGroup> groups=ProfileList.orderedGroups(groupingNames(),all,groupByIp?Collections.emptyList():app.groupOrder());
        groups.removeIf(g->g.indices.size()<2);
        StringBuilder sig=new StringBuilder(categoryFilter).append('|').append(all.size()).append('|');for(ProfileList.NameGroup g:groups)sig.append(g.key).append(':').append(g.indices.size()).append(';');
        if(sig.toString().equals(categorySignature))return;categorySignature=sig.toString();categoryChips.removeAllViews();
        categoryChip("Все Сервера", "",all.size());
        int visible=Math.min(12,groups.size());for(int i=0;i<visible;i++){ProfileList.NameGroup g=groups.get(i);categoryChip(g.name,g.key,g.indices.size());}
        if(groups.size()>visible){Button more=button("Все категории  ›",BLUE,PANEL);more.setOnClickListener(v->{String[] labels=new String[groups.size()];for(int i=0;i<groups.size();i++)labels[i]=groups.get(i).name+" · "+groups.get(i).indices.size();new AlertDialog.Builder(this).setTitle("Категории").setItems(labels,(d,i)->selectCategory(groups.get(i).key)).setNegativeButton("Отмена",null).show();});categoryChips.addView(more);}
        if(!categoryFilter.isEmpty()&&groups.stream().skip(visible).anyMatch(g->g.key.equals(categoryFilter)))for(ProfileList.NameGroup g:groups)if(g.key.equals(categoryFilter)){categoryChip(g.name,g.key,g.indices.size());break;}
    }
    private void selectCategory(String key){serverPage=0;categoryFilter=key;adapter.collapsed.remove(key);adapter.rebuild();render();}
    private void categoryChip(String label,String key,int total){
        Button b=button(label+" · "+total,categoryFilter.equals(key)?palette.onAccent:INK,categoryFilter.equals(key)?MINT:PANEL);
        b.setTextSize(12);b.setOnClickListener(v->selectCategory(key));
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-2,dp(44));lp.rightMargin=dp(8);categoryChips.addView(b,lp);
    }
    private void startSelected(String requestedMode) {
        autoPending=false;
        scanPending = false;
        checkOnly = false;
        app.cancelChecks();
        if (app.state == State.ACTIVE) {
            if(ConnectionMode.read(this)==ConnectionMode.ONLY||app.specialVpn()||(app.selected>=0&&app.selected<app.profiles.size()&&app.profiles.get(app.selected).isAwg())){
                if(requestedMode!=null)app.engines.mode(requestedMode);
                reconnectMode();return;
            }
            if(app.selected>=0&&app.selected<app.profiles.size()){
                Profile profile=app.profiles.get(app.selected);
                String mode=requestedMode==null?app.engines.mode():requestedMode;
                if(maybeOfferTransport(profile,mode,false,()->{
                    int index=app.profiles.indexOf(profile);if(index>=0){app.select(index);startSelected(requestedMode);}
                }))return;
            }
            app.update(State.SWITCHING, requestedMode==null?"Проверка нового сервера…":"Переключение ядра на "+requestedMode+"…");
            try {
                Intent intent=new Intent(this, TunnelService.class).setAction(TunnelService.SWITCH);
                if(requestedMode!=null)intent.putExtra(TunnelService.EXTRA_ENGINE_MODE,requestedMode);
                startService(intent);
            } catch (RuntimeException e) {
                if(requestedMode!=null)app.engines.mode(requestedMode);
                failSwitchDispatch(requestedMode==null?"Не удалось сменить сервер":"Не удалось сменить ядро");
            }
        } else requestVpn();
    }

    private void failSwitchDispatch(String reason){
        app.pendingHandoffTarget=null;app.modeRestartPending=false;
        app.pendingSwitchDispatchError=reason;
        app.update(State.STOPPING,"Отключение · "+reason);
        try{
            if(!stopService(new Intent(this,TunnelService.class))){
                app.pendingSwitchDispatchError=null;app.fail(reason);
            }
        }catch(RuntimeException stopFailed){
            app.pendingSwitchDispatchError=null;app.error(reason+" · Android не подтвердил остановку VPN");
            app.update(State.ACTIVE,"Не удалось остановить VPN · откройте настройки Android");
        }
    }

    private final class ServerList extends BaseAdapter {
        // A header is represented by -1; actual profile indices are untouched.
        final List<Integer> indices = new ArrayList<>();
        final List<String> names = new ArrayList<>();
        final List<String> addressNames = new ArrayList<>();
        final List<Integer> allOrdered=new ArrayList<>();
        final java.util.Map<Integer,ProfileList.NameGroup> headers=new java.util.HashMap<>();
        final java.util.Set<String> collapsed=new java.util.HashSet<>();

        List<Profile> candidateSnapshot;
        Set<String> candidateMembership;
        List<Integer> candidateIndices=Collections.emptyList();
        String candidateQuery,candidateSource,candidateCategory,candidateProtocol;
        boolean candidateByIp;
        List<ProfileList.NameGroup> pageGroups=Collections.emptyList();
        int[] pageGroupStarts={0};
        List<Integer> matchingIndices() {
            String query=filter.getText().toString().trim().toLowerCase(Locale.ROOT);
            if(candidateSnapshot!=displayed||candidateMembership!=sourceMembers||!query.equals(candidateQuery)||!sourceFilter.equals(candidateSource)
                    ||!categoryFilter.equals(candidateCategory)||!protocolFilter.equals(candidateProtocol)||groupByIp!=candidateByIp){
                List<Integer> base=app.subscriptionType(sourceFilter)==NodeType.RELAY?null:app.searchProfiles(displayed,sourceFilter,categoryFilter,groupByIp,protocolFilter,query);
                if(base==null){
                    base=new ArrayList<>();
                    for(int i=0;i<names.size();i++){
                        final int index=i;Profile p=displayed.get(i);
                        if(NodeType.category(p)==app.subscriptionType(sourceFilter)&&ServerImportPolicy.includes(sourceMembers,p)&&(categoryFilter.isEmpty()||groupKey(i).equals(categoryFilter))
                                &&ServerFilters.any(protocolFilter,wanted->ProfileList.matchesProtocol(displayed.get(index),wanted))
                                &&(names.get(i).toLowerCase(Locale.ROOT).contains(query)||ProfileList.connectionLabel(p).toLowerCase(Locale.ROOT).contains(query)
                                ||addressNames.get(i).toLowerCase(Locale.ROOT).contains(query)||p.protocol.contains(query)))base.add(i);
                    }
                }
                candidateSnapshot=displayed;candidateMembership=sourceMembers;candidateQuery=query;candidateSource=sourceFilter;
                candidateCategory=categoryFilter;candidateProtocol=protocolFilter;candidateByIp=groupByIp;candidateIndices=base;
            }
            if(securityFilter.isEmpty()&&transportFilter.isEmpty()&&flowFilter.isEmpty()&&byeDpiFilter.isEmpty())return new ArrayList<>(candidateIndices);
            List<Integer> visible=new ArrayList<>();
            for(int i:candidateIndices)if(matchesAdvancedFilters(i))visible.add(i);
            return visible;
        }
        List<Integer> completeManualOrder(){
            List<Integer> all=new ArrayList<>();
            for(int i=0;i<names.size();i++)all.add(i);
            if(app.hasManualProfileOrder())return all;
            List<Integer> ordered=new ArrayList<>();
            for(ProfileList.NameGroup group:ProfileList.orderedGroups(names,all,app.groupOrder()))ordered.addAll(group.indices);
            return ordered;
        }
        void rebuild() {
            if(draggedProfile!=null)finishProfileDrag(false);
            rebuildRows();
        }
        void rebuildRows() {
            String query=filter.getText().toString().trim().toLowerCase(Locale.ROOT);
            List<Integer> visible=matchingIndices();
            indices.clear(); headers.clear();
            List<ProfileList.NameGroup> groups;
            if(!groupByIp&&latencySort==0&&(dragOrder!=null||app.hasManualProfileOrder())){
                // Preserve actual manual order even across names. Contiguous
                // equal-name rows keep their usual collapsible heading.
                groups=new ArrayList<>();
                java.util.Set<Integer> eligible=new java.util.HashSet<>(visible);
                ProfileList.NameGroup run=null;
                List<Integer> order=dragOrder==null?completeManualOrder():dragOrder;
                for(int i:order){
                    if(!eligible.contains(i))continue;
                    String label=names.get(i),key=ProfileList.groupKey(label);
                    if(run==null||!run.key.equals(key)){run=new ProfileList.NameGroup(key,label);groups.add(run);}
                    run.indices.add(i);
                }
            }else groups=ProfileList.orderedGroups(groupingNames(),visible,groupByIp?Collections.emptyList():app.groupOrder());
            // Drop collapse state only when the group has disappeared from the
            // actual list, not when it is hidden by search or protocol filter.
            java.util.Set<String> existing=new java.util.HashSet<>();
            for(String name:groupingNames()) existing.add(ProfileList.groupKey(name));
            collapsed.retainAll(existing);
            allOrdered.clear();
            long[] values=latencySort==0?null:new long[displayed.size()];
            if(values!=null)for(int i:visible){Long value=latencySort==1?Long.valueOf(app.tcpLatency(displayed.get(i))):app.latency.get(i);if(value==null&&latencySort!=1)value=app.savedTests(displayed.get(i)).httpsMs();values[i]=value==null||value<0?Long.MAX_VALUE:value;}
            for(ProfileList.NameGroup group:groups){
                if(values!=null)group.indices.sort(java.util.Comparator.comparingLong(i->values[i]));
                allOrdered.addAll(group.indices);
            }
            pageGroups=groups;pageGroupStarts=new int[groups.size()+1];
            for(int i=0;i<groups.size();i++)pageGroupStarts[i+1]=pageGroupStarts[i]+groups.get(i).indices.size();
            renderPage();
        }
        void renderPage(){
            String query=filter.getText().toString().trim();
            indices.clear();headers.clear();
            int pages=Math.max(1,(allOrdered.size()+pageSize-1)/pageSize);
            serverPage=Math.max(0,Math.min(serverPage,pages-1));
            int from=serverPage*pageSize,to=Math.min(allOrdered.size(),from+pageSize);
            int first=java.util.Arrays.binarySearch(pageGroupStarts,from);
            if(first<0)first=-first-2;
            for(int g=Math.max(0,first);g<pageGroups.size()&&pageGroupStarts[g]<to;g++){
                ProfileList.NameGroup group=pageGroups.get(g);int offset=pageGroupStarts[g],end=pageGroupStarts[g+1];
                if(end>from&&offset<to){
                    if(group.indices.size()>1){
                        headers.put(indices.size(),group);indices.add(-1);
                    }
                    if(query.isEmpty()&&collapsed.contains(group.key)&&group.indices.size()>1)continue;
                    indices.addAll(group.indices.subList(Math.max(0,from-offset),Math.min(group.indices.size(),to-offset)));
                }
            }
            if(pageBar!=null){
                pageBar.setVisibility(pages>1?View.VISIBLE:View.GONE);
                pageLabel.setText(allOrdered.isEmpty()?"0 серверов":(serverPage+1)+" / "+pages+" · "+(from+1)+"–"+to+" из "+allOrdered.size());
                pagePrev.setEnabled(serverPage>0);pageNext.setEnabled(serverPage+1<pages);
            }
            notifyDataSetChanged();
        }

        void toggle(ProfileList.NameGroup group) {
            if(!collapsed.add(group.key)) collapsed.remove(group.key);
            renderPage();
        }

        void activate(int position) {
            if(position<0 || position>=indices.size()) return;
            ProfileList.NameGroup group=headers.get(position);
            if(group!=null) toggle(group);
            else tapServer(displayed.get(indices.get(position)));
        }

        void refreshVisibleRows() {
            // Visible children include the ListView header and group headers.
            // Refresh by the actual bound profile/group, never by visual position.
            for(int child=0;child<servers.getChildCount();child++) {
                View view=servers.getChildAt(child);
                if(view.getTag() instanceof Row) {
                    Row row=(Row)view.getTag();
                    int index=row.boundIndex;
                    if(index<0||index>=displayed.size()||displayed.get(index)!=row.boundProfile)
                        index=displayed.indexOf(row.boundProfile);
                    if(index>=0)row.bind(index);
                } else if(view.getTag() instanceof GroupRow) {
                    GroupRow row=(GroupRow)view.getTag();
                    ProfileList.NameGroup group=headers.get(servers.getFirstVisiblePosition()+child-servers.getHeaderViewsCount());
                    if(group!=null&&group.key.equals(row.boundKey))row.bind(group);
                }
            }
        }

        public int getCount() { return indices.size(); }
        public Profile getItem(int position) {
            int index=indices.get(position);
            return index<0?null:displayed.get(index);
        }
        public long getItemId(int position) {
            return indices.get(position)<0?-1L-position:indices.get(position);
        }
        @Override public int getViewTypeCount() { return 2; }
        @Override public int getItemViewType(int position) { return indices.get(position)<0?1:0; }
        public View getView(int position, View recycled, ViewGroup parent) {
            ProfileList.NameGroup group=headers.get(position);
            if(group!=null) {
                GroupRow row=recycled==null?new GroupRow():(GroupRow)recycled.getTag();
                row.bind(group);
                return row.outer;
            }
            Row row=recycled==null?new Row():(Row)recycled.getTag();
            row.bind(indices.get(position));
            return row.outer;
        }
    }

    private boolean canContinueServerDrag(){
        return screen==1&&!groupByIp&&exportSelection.active()&&latencySort==0&&app.canReorder()
                &&dragList==app.profiles&&app.profiles.contains(draggedProfile);
    }
    private Row visibleServerRow(View child){
        Object tag=child.getTag();return tag instanceof Row?(Row)tag:null;
    }
    private boolean startProfileGesture(MotionEvent event){
        if(screen!=1||!exportSelection.active()||servers==null||!servers.isShown())return false;
        int[] listPos=new int[2],handlePos=new int[2];
        servers.getLocationOnScreen(listPos);
        float x=event.getRawX(),y=event.getRawY();
        if(x<listPos[0]||x>=listPos[0]+servers.getWidth()||y<listPos[1]||y>=listPos[1]+servers.getHeight())return false;
        for(int i=0;i<servers.getChildCount();i++){
            Row row=visibleServerRow(servers.getChildAt(i));
            if(row==null||row.boundProfile==null||!row.remove.isShown())continue;
            row.remove.getLocationOnScreen(handlePos);
            if(x<handlePos[0]||x>=handlePos[0]+row.remove.getWidth()
                    ||y<handlePos[1]||y>=handlePos[1]+row.remove.getHeight())continue;
            if(groupByIp||latencySort!=0||!app.canReorder()){
                importNotice(latencySort!=0?"Выберите ручную сортировку":"Перемещение доступно после остановки VPN и проверок");
                return true;
            }
            if(row.card.getWidth()<=0||row.card.getHeight()<=0)return false;
            draggedProfile=row.boundProfile;dragList=app.profiles;
            dragOrder=adapter.completeManualOrder();dragOrderChanged=false;dragLayoutPending=false;
            dragPointer=event.getPointerId(0);dragStartY=event.getRawY();
            int[] host=new int[2],cardPos=new int[2];
            serverDragHost.getLocationOnScreen(host);row.card.getLocationOnScreen(cardPos);
            dragLeft=cardPos[0]-host[0];dragWidth=row.card.getWidth();dragHeight=row.card.getHeight();
            dragGrabY=event.getRawY()-cardPos[1];dragY=event.getRawY()-host[1];
            dragBitmap=android.graphics.Bitmap.createBitmap(dragWidth,dragHeight,android.graphics.Bitmap.Config.ARGB_8888);
            row.card.draw(new android.graphics.Canvas(dragBitmap));
            return true;
        }
        return false;
    }
    @Override public boolean dispatchTouchEvent(MotionEvent event){
        int action=event.getActionMasked();
        if(screen==1){
            if(action==MotionEvent.ACTION_DOWN)userTouchActive=true;
            if(action==MotionEvent.ACTION_UP||action==MotionEvent.ACTION_CANCEL)userTouchActive=false;
            markScanInteraction();
        }else if(action==MotionEvent.ACTION_UP||action==MotionEvent.ACTION_CANCEL)userTouchActive=false;
        if(action==MotionEvent.ACTION_DOWN){
            finishProfileDrag(false);
            dragGesture=startProfileGesture(event);
            if(dragGesture)return true;
        }
        if(!dragGesture)return super.dispatchTouchEvent(event);
        if(action==MotionEvent.ACTION_CANCEL||action==MotionEvent.ACTION_POINTER_DOWN){
            finishProfileDrag(false);
            if(action==MotionEvent.ACTION_CANCEL)dragGesture=false;
            return true;
        }
        if(action==MotionEvent.ACTION_MOVE&&draggedProfile!=null){
            if(!canContinueServerDrag()||event.findPointerIndex(dragPointer)<0){finishProfileDrag(false);return true;}
            int[] host=new int[2];serverDragHost.getLocationOnScreen(host);
            dragY=event.getRawY()-host[1];
            if(!dragMoved&&Math.abs(event.getRawY()-dragStartY)>ViewConfiguration.get(this).getScaledTouchSlop()){
                dragMoved=true;
                dragPreview=new ImageView(this);
                dragPreview.setImageBitmap(dragBitmap);dragPreview.setScaleType(ImageView.ScaleType.FIT_XY);
                dragPreview.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
                dragPreview.setElevation(dp(8));dragPreview.setAlpha(.96f);
                FrameLayout.LayoutParams p=new FrameLayout.LayoutParams(dragWidth,dragHeight,Gravity.TOP|Gravity.LEFT);
                p.leftMargin=dragLeft;serverDragHost.addView(dragPreview,p);
                serverDragHost.postOnAnimation(dragFrame);
            }
            if(dragMoved)updateProfileDrop();
        }
        if(action==MotionEvent.ACTION_UP){
            if(draggedProfile!=null&&dragMoved){
                int[] host=new int[2];serverDragHost.getLocationOnScreen(host);dragY=event.getRawY()-host[1];updateProfileDrop();
            }
            finishProfileDrag(true);
            dragGesture=false;
        }
        return true;
    }
    private void updateProfileDrop(){
        if(dragPreview==null||!dragMoved||draggedProfile==null||dragOrder==null)return;
        float top=Math.max(0,Math.min(Math.max(0,servers.getHeight()-dragHeight),dragY-dragGrabY));
        dragPreview.setTranslationY(top);
        if(dragLayoutPending)return;
        float y=top+dragHeight/2f;
        int source=dragList.indexOf(draggedProfile),from=dragOrder.indexOf(source);
        if(from<0)return;
        int target=from;float distance=Float.MAX_VALUE;
        int first=servers.getFirstVisiblePosition();
        // Only use children corresponding to the latest adapter layout.
        for(int k=0;k<servers.getChildCount();k++){
            Row row=visibleServerRow(servers.getChildAt(k));if(row==null||row.boundProfile==null)continue;
            int pos=first+k-servers.getHeaderViewsCount();
            if(pos<0||pos>=adapter.getCount()||adapter.getItem(pos)!=row.boundProfile)return;
            if(row.boundProfile==draggedProfile)continue;
            int rank=dragOrder.indexOf(row.boundIndex);if(rank<0)continue;
            float middle=(row.outer.getTop()+row.outer.getBottom())/2f;
            if((rank>from&&y>middle+dp(4))||(rank<from&&y<middle-dp(4))){
                float d=Math.abs(y-middle);
                if(d<distance){distance=d;target=rank;}
            }
        }
        if(target==from){
            for(int k=0;k<servers.getChildCount();k++){
                Row row=visibleServerRow(servers.getChildAt(k));if(row!=null)row.applyProfileDrag(false);
            }
            return;
        }
        java.util.IdentityHashMap<Profile,Integer> oldTops=new java.util.IdentityHashMap<>();
        for(int k=0;k<servers.getChildCount();k++){
            Row row=visibleServerRow(servers.getChildAt(k));
            if(row!=null&&row.boundProfile!=null)oldTops.put(row.boundProfile,row.outer.getTop());
        }
        int anchorTop=servers.getChildCount()==0?0:servers.getChildAt(0).getTop();
        dragOrder.remove(from);dragOrder.add(target,source);dragOrderChanged=true;
        dragLayoutPending=true;
        adapter.rebuildRows();
        servers.setSelectionFromTop(Math.min(first,Math.max(0,servers.getCount()-1)),anchorTop);
        final Profile moving=draggedProfile;
        servers.getViewTreeObserver().addOnPreDrawListener(new android.view.ViewTreeObserver.OnPreDrawListener(){
            @Override public boolean onPreDraw(){
                if(servers.getViewTreeObserver().isAlive())servers.getViewTreeObserver().removeOnPreDrawListener(this);
                if(draggedProfile!=moving)return true;
                dragLayoutPending=false;
                for(int k=0;k<servers.getChildCount();k++){
                    Row row=visibleServerRow(servers.getChildAt(k));if(row==null)continue;
                    row.applyProfileDrag(false);
                    Integer previous=oldTops.get(row.boundProfile);
                    if(previous!=null&&row.boundProfile!=moving){
                        row.card.animate().cancel();row.card.setTranslationY(previous-row.outer.getTop());
                        row.card.animate().translationY(0).setDuration(110).start();
                    }
                }
                return true;
            }
        });
    }
    private void finishProfileDrag(boolean commit){
        if(draggedProfile==null)return;
        List<Profile> snapshot=dragList;List<Integer> order=dragOrder;
        boolean changed=dragOrderChanged;
        boolean save=commit&&changed&&canContinueServerDrag()&&order!=null;
        draggedProfile=null;dragList=null;dragOrder=null;dragMoved=false;dragOrderChanged=false;dragLayoutPending=false;dragPointer=-1;
        serverDragHost.removeCallbacks(dragFrame);
        if(dragPreview!=null){dragPreview.setImageDrawable(null);serverDragHost.removeView(dragPreview);dragPreview=null;}
        dragBitmap=null;
        for(int i=0;i<servers.getChildCount();i++){
            Row row=visibleServerRow(servers.getChildAt(i));
            if(row!=null){row.card.animate().cancel();row.card.setTranslationY(0);row.applyProfileDrag(false);}
        }
        if(save){
            int first=servers.getFirstVisiblePosition();
            int anchorTop=servers.getChildCount()==0?0:servers.getChildAt(0).getTop();
            if(!app.saveServerOrder(snapshot,order)){
                adapter.rebuildRows();
                app.error("Не удалось сохранить порядок серверов");
                importNotice("Не удалось сохранить порядок серверов");
            }else servers.setSelectionFromTop(Math.min(first,Math.max(0,servers.getCount()-1)),anchorTop);
        }else if(changed&&displayed==snapshot&&snapshot==app.profiles)adapter.rebuildRows();
    }

    private static final class ServerDrag {
        final Profile profile;final String group;
        ServerDrag(Profile p,String g){profile=p;group=g;}
    }
    private void installLongDrag(View view,java.util.function.Supplier<ServerDrag> target,Runnable stationary){
        final float[] origin=new float[2];final boolean[] armed={false};
        int slop=android.view.ViewConfiguration.get(this).getScaledTouchSlop();
        view.setOnLongClickListener(v->{armed[0]=true;v.getParent().requestDisallowInterceptTouchEvent(true);return true;});
        view.setOnTouchListener((v,event)->{
            switch(event.getActionMasked()){
                case android.view.MotionEvent.ACTION_DOWN: origin[0]=event.getX();origin[1]=event.getY();armed[0]=false;break;
                case android.view.MotionEvent.ACTION_MOVE: if(armed[0]&&Math.hypot(event.getX()-origin[0],event.getY()-origin[1])>slop&&startServerDrag(v,target.get())){armed[0]=false;v.setPressed(false);return true;}break;
                case android.view.MotionEvent.ACTION_UP: if(armed[0]){armed[0]=false;v.getParent().requestDisallowInterceptTouchEvent(false);v.setPressed(false);stationary.run();return true;}break;
                case android.view.MotionEvent.ACTION_CANCEL: armed[0]=false;v.getParent().requestDisallowInterceptTouchEvent(false);break;
            }return false;
        });
    }
    private boolean startServerDrag(View handle,ServerDrag drag){
        if(groupByIp||latencySort!=0||!app.canReorder()||drag==null||(drag.profile!=null&&!exportSelection.active())||(drag.profile==null&&exportSelection.active()))return false;
        return handle.startDragAndDrop(android.content.ClipData.newPlainText("igla-order",""),
                new View.DragShadowBuilder(handle),drag,0);
    }
    private boolean handleServerDrop(android.view.DragEvent event,Profile target,String group){
        if(!(event.getLocalState() instanceof ServerDrag))return false;
        ServerDrag drag=(ServerDrag)event.getLocalState();
        if((drag.profile==null)!=(target==null))return false;
        if(event.getAction()==android.view.DragEvent.ACTION_DROP){
            boolean moved=target==null?app.moveGroup(drag.group,group):app.moveServer(drag.profile,target);
            if(moved){categoriesFrom=null;categorySignature="";renderCategories();}
            return moved;
        }
        return true;
    }
    private final class GroupRow {
        final LinearLayout outer=box(false);
        final TextView label=text("",14,BLUE,true);
        final TextView countLabel=text("",12,MUTED,false);
        String boundKey="";
        GroupRow() {
            outer.setTag(this);
            outer.setGravity(Gravity.CENTER_VERTICAL);
            outer.setPadding(dp(12),dp(9),dp(12),dp(5));
            label.setSingleLine(true);
            label.setEllipsize(android.text.TextUtils.TruncateAt.END);
            outer.addView(label,new LinearLayout.LayoutParams(0,-2,1));
            outer.addView(countLabel,new LinearLayout.LayoutParams(-2,-2));
            installLongDrag(outer,()->new ServerDrag(null,boundKey),()->{});
            outer.setOnDragListener((v,e)->handleServerDrop(e,null,boundKey));
            outer.setFocusable(false);
        }
        void bind(ProfileList.NameGroup group) {
            boundKey=group.key;
            boolean folded=adapter.collapsed.contains(group.key)
                    && filter.getText().toString().trim().isEmpty();
            label.setText((folded?"▸  ":"▾  ")+group.name);
            countLabel.setText(group.indices.size()+"  "+(group.indices.contains(app.active)?"· ●":""));
            outer.setContentDescription(group.name+", серверов: "+group.indices.size()
                    +(group.indices.contains(app.active)?", активное подключение":"")
                    +(folded?", раскрыть":", свернуть"));
            outer.setOnClickListener(v->adapter.toggle(group));
        }
    }

    private final class Row {
        final LinearLayout outer = box(true), card = box(false);
        final TextView incompatibleMark=text("× ByeDPI",12,0xffd32f2f,false);
        final TextView metrics=text("",12,MUTED,false);
        final TextView error=text("",12,0xffd32f2f,false);
        final TextView title = text("", 16, INK, true),
                subtitle = text("", 12, MUTED, false), selection = text("", 19, MINT, true);
        final Button remove=button("⋯",BLUE,PANEL);
        final CheckBox check=new CheckBox(MainActivity.this);
        int boundIndex=-1;
        Profile boundProfile;

        Row() {
            outer.setTag(this);
            outer.setPadding(0, dp(4), 0, dp(4));
            outer.addView(card, -1, -2);
            incompatibleMark.setGravity(Gravity.END);
            card.setPadding(dp(12), dp(12), dp(14), dp(12));
            check.setTag("server-selection-check");check.setFocusable(false);
            check.setButtonTintList(new ColorStateList(new int[][]{new int[]{android.R.attr.state_checked},new int[]{}},new int[]{MINT,MUTED}));
            check.setPadding(0,0,0,0);check.setVisibility(View.GONE);
            card.addView(check,dp(42),dp(44));
            LinearLayout info = box(true);
            info.setPadding(0, 0, dp(8), 0);
            LinearLayout heading=box(false);
            flex(heading,title);
            heading.addView(incompatibleMark,-2,-2);
            info.addView(heading,-1,-2);
            info.addView(subtitle);
            info.addView(metrics);
            metrics.setSingleLine(false);error.setSingleLine(false);error.setEllipsize(null);info.addView(error);
            flex(card, info);
            card.addView(selection);
            remove.setTextSize(21); remove.setPadding(0,0,0,0);
            remove.setFocusable(false);
            remove.setBackground(new android.graphics.drawable.InsetDrawable(new RippleDrawable(ColorStateList.valueOf(0x405588aa),shape(PANEL,14,0),null),dp(4)));
            card.addView(remove,dp(40),dp(42));
            card.setOnLongClickListener(v->{toggleExportSelection(boundProfile);return true;});
            // The activity owns the handle gesture so it survives ListView recycling.
        }

        private float restingAlpha=1f;
        private void applyProfileDrag(boolean animate){
            boolean active=dragMoved&&draggedProfile!=null;
            card.setAlpha(active&&boundProfile==draggedProfile?0f:restingAlpha);
        }
        void bind(int index) {
            boundIndex=index;
            Profile item=displayed.get(index);
            boolean sameRow=boundProfile==item;
            if(!sameRow){card.animate().cancel();card.setTranslationY(0);}
            boundProfile=item;
            // In selection mode tapping the row changes only its checkmark.
            // The per-server overflow becomes a drag handle only while selecting.
            card.setOnClickListener(v->tapServer(item));
            card.setFocusable(false);
            remove.setContentDescription((exportSelection.active()?"Переместить: ":"Действия: ")+name(index));
            remove.setOnClickListener(v->{if(!exportSelection.active())showProfileActions(item);});
            remove.setEnabled(canOpenProfileActions());
            remove.setAlpha(remove.isEnabled()?1:.4f);
            boolean active=index==app.active;
            boolean pending=app.state==State.PERMISSION || app.state==State.STARTING || app.state==State.SWITCHING || (app.state==State.STOPPING&&app.pendingHandoffTarget!=null);
            boolean scanCurrent=app.state==State.SCANNING&&ProfileList.identity(item).equals(app.scanProfileId);
            boolean chosen=scanCurrent||(pending ? index==app.selected : active);
            boolean selecting=exportSelection.active(), marked=selecting&&exportSelection.contains(item);
            card.setBackground(shape((selecting?marked:chosen)?SELECTED:PANEL,17,(selecting?marked:chosen)?MINT:0));
            check.setVisibility(selecting?View.VISIBLE:View.GONE);
            check.setChecked(marked);check.setEnabled(canExport());
            check.setContentDescription("Выбрать сервер: "+name(index));
            check.setOnClickListener(v->toggleExportSelection(item));
            selection.setVisibility(selecting?View.GONE:View.VISIBLE);
            remove.setVisibility(View.VISIBLE);
            title.setText(name(index));
            if(!NodeType.vpn(item)){
                incompatibleMark.setVisibility(View.GONE);error.setVisibility(View.GONE);metrics.setVisibility(View.GONE);
                subtitle.setText(ProfileList.connectionLabel(item)+" · "+ProfileList.endpointGroup(item));
                subtitle.setTextColor(MUTED);selection.setText(chosen?"◉":"○");selection.setTextColor(chosen?MINT:MUTED);
                restingAlpha=1f;applyProfileDrag(sameRow&&dragMoved);return;
            }
            boolean combinedMode=NodeType.vpn(item)&&ConnectionMode.read(MainActivity.this)==ConnectionMode.COMBINED;
            boolean udpTransport=NodeType.vpn(item)&&ChainSettings.udpExit(item);
            boolean incompatible=combinedMode&&!udpTransport&&!supportsByeDpi(item);
            incompatibleMark.setText(udpTransport?"только vpn":"× ByeDPI");
            incompatibleMark.setTextColor(udpTransport?MUTED:0xffd32f2f);
            incompatibleMark.setVisibility(incompatible||combinedMode&&udpTransport?View.VISIBLE:View.GONE);
            Long ms = app.latency.get(index);
            ScanPolicy.Result measured=app.freshScanResult(index);
            boolean scanning=app.state==State.SCANNING;
            if(scanning&&measured==null)measured=app.scanResults.get(index);
            restingAlpha=scanning&&!scanCurrent&&measured==null&&app.scanOwner()!=null&&app.scanOwner().includes(ProfileList.identity(item))?.55f:1f;
            applyProfileDrag(sameRow&&dragMoved);
            if(app.checkpointScan()&&measured==null&&!active)ms=null; // stale batch latency is not a fresh measurement
            SavedServerTests saved=app.savedTests(item);
            boolean historical=ms==null&&saved.httpsMs()!=null;
            if(historical)ms=saved.httpsMs();
            String delay="";
            String speed="";
            String problem=app.connectionError(item);
            if(problem==null&&measured!=null){
                problem=ScanPolicy.displayError(measured);
            }
            if(problem==null&&measured==null&&saved.latestAt()>0&&!saved.problem().isEmpty()){problem=saved.problem();historical=true;}
            if(problem==null)problem=ms!=null&&ms<0?"Нет соединения":"";
            if(problem.isEmpty()&&measured!=null&&measured.ms>=0){
                if(measured.byeDpiUsed())delay+=" · + ByeDPI";
                else if(measured.udpOnly()){if(!combinedMode||!udpTransport)delay+=" · только vpn";}
                else if(app.scanOwner()!=null&&app.scanOwner().byeDpi)delay+=" · VPN";
            }
            error.setText(problem);error.setVisibility(problem.isEmpty()?View.GONE:View.VISIBLE);
            Double connectedSpeed=app.connectedSpeeds.get(index);
            if(connectedSpeed!=null) speed="↓ "+TunTraffic.speedLabel(connectedSpeed);
            else if(measured!=null&&measured.mbps>0)
                speed=(active&&ConnectionMode.COMBINED.label.equals(app.actualConnectionMode)?"Тест: ↓ ":"↓ ")+TunTraffic.speedLabel(measured.mbps);
            else if(measured!=null&&(measured.speedUnmeasured()||(measured.verdict==ScanPolicy.Verdict.TIMEOUT&&measured.ms>=0)))speed="↓ —";
            else if(saved.mbps()!=null){historical=true;speed=saved.mbps()>0?"↓ "+TunTraffic.speedLabel(saved.mbps()):"↓ —";}
            long tcp=app.tcpLatency(item);
            String metricText=(tcp<0?"":"TCP "+tcp+" мс  ")+(ms==null||ms<0?"":"HTTPS "+ms+" мс")+(speed.isEmpty()?"":"  "+speed);
            if(historical&&saved.latestAt()>0)metricText+=(metricText.trim().isEmpty()?"":" · ")+"сохранено "+java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT,java.text.DateFormat.SHORT).format(new java.util.Date(saved.latestAt()));
            metrics.setText(metricText.trim());metrics.setVisibility(metricText.trim().isEmpty()?View.GONE:View.VISIBLE);
            if(app.isVerified(displayed.get(index))) delay+=" · ✓ проверен";
            boolean insecure=NodeType.vpn(item)&&Hy2TlsPolicy.INSECURE.equals(app.engines.hy2Trust(item).mode);
            if(insecure)delay+=" · TLS без проверки";
            subtitle.setText(getString(R.string.description, ProfileList.connectionLabel(item),
                    "", delay));
            subtitle.setTextColor(insecure?PEACH:active?MINT:ms!=null&&ms<0?PEACH:MUTED);
            selection.setText(chosen ? "◉" : active ? "●" : "○");
            selection.setTextColor(chosen || active ? MINT : MUTED);
        }
    }

    private boolean supportsByeDpi(Profile item){
        String engine=app.engines.mode();
        boolean chain;
        try{chain=new SettingsRepository(this).chain().enabled;}catch(RuntimeException invalid){chain=true;}
        if(!engine.equals(compatibilityEngine)||chain!=compatibilityChain){
            byeDpiCompatibility.clear();compatibilityEngine=engine;compatibilityChain=chain;
        }
        Boolean cached=byeDpiCompatibility.get(item);
        if(cached==null){cached=ConnectionMode.compatible(app.engines,item);byeDpiCompatibility.put(item,cached);}
        return cached;
    }
    private void requestVpn() {
        if(GatewaySharingService.blocksVpn(this)){app.hy2RetryTargets.clear();importNotice("Остановите Gateway или восстановите сеть");return;}
        if(!scanPending&&!checkOnly&&ConnectionMode.read(this).localSession()){
            autoPending=false;startStandaloneByeDpiPermission();return;
        }
        if(!scanPending&&(app.profiles.isEmpty()||!NodeType.vpn(app.profiles.get(app.selected)))){importNotice("Выберите VPN-сервер");return;}
        if(!scanPending&&!autoPending&&!checkOnly&&app.selected>=0&&app.selected<app.profiles.size()
                &&maybeOfferTransport(app.profiles.get(app.selected),app.engines.mode(),false,this::requestVpn))return;
        app.update(State.PERMISSION, "Ожидание разрешения…");
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                && !getPreferences(MODE_PRIVATE).getBoolean("asked", false)) {
            getPreferences(MODE_PRIVATE).edit().putBoolean("asked", true).apply();
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, NOTIFICATIONS);
        } else {
            prepareVpn();
        }
    }

    @Override public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        // Notification permission is optional for foreground VPNs.
        if (request == NOTIFICATIONS && app.state == State.PERMISSION) prepareVpn();
    }

    private void prepareVpn() {
        try {
            Intent consent = VpnService.prepare(this);
            if (consent == null) connect();
            else startActivityForResult(consent, VPN);
        } catch (RuntimeException e) {
            app.fail("Не удалось запросить разрешение VPN");
        }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if(request==BYEDPI_COMPARE_VPN){
            if(app.state==State.PERMISSION&&app.pendingByeDpiComparison!=null){
                if(result==RESULT_OK)startByeDpiComparisonService();
                else app.fail("Сравнение ByeDPI: разрешение VPN не получено");
            }
            return;
        }
        if(request==BYEDPI_VPN){
            if(result==RESULT_OK&&app.byeDpiMode&&app.state==State.PERMISSION)startStandaloneByeDpiService();
            else if(app.byeDpiMode&&app.state==State.PERMISSION)app.fail("ByeDPI: разрешение VPN не получено");
            return;
        }
        if(request==AWG_VPN){
            if(result==RESULT_OK&&app.awgMode&&app.state==State.PERMISSION)startAmneziaService();
            else if(app.awgMode&&app.state==State.PERMISSION)app.fail("AmneziaWG: разрешение VPN не получено");
            return;
        }
        if(request==IMPORT_FILE){if(result==RESULT_OK&&data!=null&&data.getData()!=null)readImportFile(data.getData());return;}
        if(request==IMPORT_QR){
            if(result==RESULT_OK&&data!=null){
                com.google.zxing.integration.android.IntentResult scanned=com.google.zxing.integration.android.IntentIntegrator.parseActivityResult(result,data);
                if(scanned!=null&&scanned.getContents()!=null&&"QR_CODE".equals(scanned.getFormatName()))importPayload(scanned.getContents());
                else importNotice("QR-код не распознан");
            }return;
        }
        if (request == EXPORT) {
            if (result == RESULT_OK) saveExport(data);
            else app.pendingExport=null;
            return;
        }
        if (request == VPN && app.state == State.PERMISSION) {
            if (result == RESULT_OK) connect();
            else { app.hy2RetryTargets.clear();scanPending=false; autoPending=false; checkOnly=false; app.fail("Разрешение VPN не получено"); }
        }
    }

    private void connect() {
        if(!scanPending&&(app.profiles.isEmpty()||!NodeType.vpn(app.profiles.get(app.selected)))){importNotice("Выберите VPN-сервер");return;}
        if(!scanPending&&!autoPending&&!checkOnly&&app.selected>=0&&app.selected<app.profiles.size()
                &&maybeOfferTransport(app.profiles.get(app.selected),app.engines.mode(),false,this::connect))return;
        boolean batch=scanPending;
        if(!batch)app.hy2RetryTargets.clear();
        boolean resume=batch&&scanResume;scanResume=false;
        boolean auto=autoPending&&!batch&&!checkOnly;
        autoPending=false;
        scanPending=false;
        if(batch&&pendingScanEngine!=null)app.engines.mode(pendingScanEngine);
        pendingScanEngine=null;
        if(batch&&app.scanSourceId==null)app.scanSourceId=sourceFilter;
        app.update(batch ? State.SCANNING : State.STARTING, batch ? "Подготовка проверки списка…" : "Проверка сервера…");
        try {
            startForegroundService(new Intent(this, TunnelService.class)
                    .setAction(batch ? TunnelService.SCAN : checkOnly ? TunnelService.CHECK : auto ? TunnelService.AUTO_CONNECT : TunnelService.CONNECT)
                    .putExtra("minimum",scanMinimum).putExtra("maximum_ping",scanMaxPing).putExtra("scan_tun",scanThroughTun).putExtra("scan_delete_bad",scanDeleteBad).putExtra("scan_resume",resume).putExtra("scan_https_seconds",scanTimeouts.https).putExtra("scan_speed_seconds",scanTimeouts.speed).putExtra("scan_hy2_auto_insecure",scanAutoHy2Insecure).putExtra("scan_byedpi",scanByeDpi).putExtra("scan_scoped",batch&&!resume));
            checkOnly = false;
        } catch (RuntimeException e) {
            app.fail("Не удалось запустить VPN · " + e.getClass().getSimpleName());
        }
    }

    private void openVpnSettings(){
        try{startActivity(new Intent(android.provider.Settings.ACTION_VPN_SETTINGS));}
        catch(RuntimeException unavailable){new AlertDialog.Builder(this).setMessage("Откройте системные настройки Android → Сеть → VPN → igLA VPN.").setPositiveButton("Закрыть",null).show();}
    }
    private void disconnect() {
        app.pendingHandoffTarget=null;app.modeRestartPending=false;
        if(app.systemAlwaysOn){scanAfterStop=false;scanPending=false;app.cancelListEdit();openVpnSettings();return;}
        if(GatewaySharingService.attachedActive&&GatewaySharingService.busy){
            try{startService(new Intent(this,GatewaySharingService.class).setAction(GatewaySharingService.STOP).putExtra("disconnectVpn",true));}catch(RuntimeException e){app.error("Не удалось остановить раздачу");app.refresh();}return;
        }
        if(GatewaySharingPolicy.validType(GatewaySharingService.pendingType(this))){startActivity(new Intent(this,GatewaySharingActivity.class));return;}
        app.cancelChecks();
        State previous = app.state;
        app.update(State.STOPPING, "Отключение…");
        try {
            startService(new Intent(this, TunnelService.class).setAction(TunnelService.DISCONNECT));
        } catch (RuntimeException e) {
            scanAfterStop=false; scanPending=false; app.cancelListEdit();
            app.error("Ошибка отключения VPN");
            app.update(previous, "Не удалось отключиться");
        }
    }
}


