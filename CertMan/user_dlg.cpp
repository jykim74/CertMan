/*
 * Copyright (C) 2024 JayKim <jykim74@gmail.com>
 *
 * All rights reserved.
 */
#include "mainwindow.h"
#include "man_applet.h"
#include "db_mgr.h"

#include "js_gen.h"
#include "js_bin.h"
#include "js_pki.h"
#include "js_json_msg.h"
#include "js_http.h"

#include "user_dlg.h"
#include "user_rec.h"
#include "man_applet.h"
#include "mainwindow.h"
#include "settings_mgr.h"
#include "commons.h"
#include "man_tree_view.h"

const QStringList kUserStatus = { "Invalid", "Register", "Issue", "Stop" };

UserDlg::UserDlg(QWidget *parent) :
    QDialog(parent)
{
    setupUi(this);
    user_num_ = -1;

    initUI();

#if defined(Q_OS_MAC)
    layout()->setSpacing(5);
#endif
    resize(minimumSizeHint().width(), minimumSizeHint().height());
}

UserDlg::~UserDlg()
{

}

int UserDlg::loadUser( int nNum )
{
    UserRec userRec;
    DBMgr* dbMgr = manApplet->dbMgr();

    int ret = dbMgr->getUserRec( nNum, userRec );
    if( ret == JSR_OK )
    {
        mNameText->setText( userRec.getName() );
        mSSNText->setText( userRec.getSSN() );
        mEmailText->setText( userRec.getEmail() );
        mAuthCodeText->setText( userRec.getAuthCode() );
        mRefNumText->setText( userRec.getRefNum() );

        user_num_ = nNum;

        setWindowTitle( tr( "Modify a user" ));
    }

    return 0;
}

void UserDlg::showEvent(QShowEvent *event)
{
    initialize();
}

void UserDlg::accept()
{
    BIN binRef = {0,0};
//    char *pHexRef = NULL;
    time_t now_t = time(NULL);

    DBMgr* dbMgr = manApplet->dbMgr();
    if( dbMgr == NULL ) return;

    UserRec     user;

    QString strName = mNameText->text();
    QString strSSN = mSSNText->text();
    QString strEmail = mEmailText->text();
    int nStatus = mStatusCombo->currentIndex();
    QString strRefNum = mRefNumText->text();
    QString strAuthCode = mAuthCodeText->text();

    if( strName.length() < 1 )
    {
        manApplet->warningBox(tr( "Enter a name" ), this );
        mNameText->setFocus();
        return;
    }

    if( strSSN.length() < 1 )
    {
        manApplet->warningBox(tr( "Enter an SSN"), this );
        mSSNText->setFocus();
        return;
    }

    if( strEmail.length() < 1 )
    {
        manApplet->warningBox( tr( "Enter an email" ), this );
        mEmailText->setFocus();
        return;
    }

    JS_BIN_set( &binRef, (unsigned char *)strRefNum.toStdString().c_str(), strRefNum.length() );
//    JS_BIN_encodeHex( &binRef, &pHexRef );

    user.setRegTime( now_t );
    user.setName( strName );
    user.setSSN( strSSN );
    user.setEmail( strEmail );
    user.setStatus( nStatus );
    user.setRefNum( strRefNum );
    user.setAuthCode( strAuthCode );

    if( user_num_ > 0 )
        dbMgr->modUserRec( user_num_, user );
    else
        dbMgr->addUserRec( user );

    JS_BIN_reset( &binRef );
//    if( pHexRef ) JS_free( pHexRef );

    if( manApplet->isENT() )
        addAudit( manApplet->dbMgr(), JS_GEN_KIND_CERT_STUDIO, JS_GEN_OP_REG_USER, "" );


    QDialog::accept();
    manApplet->mainWindow()->createRightUserList();
}

void UserDlg::getRefNum()
{
    DBMgr* dbMgr = manApplet->dbMgr();
    if( dbMgr == NULL ) return;

    int nSeq = dbMgr->getLastVal( "TB_USER" );
    nSeq++;

    mRefNumText->setText( QString("%1").arg( nSeq));
}

void UserDlg::getAuthCode()
{
    BIN binRand = {0,0};
    char    *pRand = NULL;

    JS_PKI_genRandom( 4, &binRand );
    JS_BIN_encodeHex( &binRand, &pRand );

    mAuthCodeText->setText( pRand );

    JS_BIN_reset( &binRand );
    if( pRand ) JS_free( pRand );
}

void UserDlg::initUI()
{
    connect( mRefNumBtn, SIGNAL(clicked()), this, SLOT(getRefNum()));
    connect( mAuthCodeBtn, SIGNAL(clicked()), this, SLOT(getAuthCode()));
    connect( mRegServerBtn, SIGNAL(clicked()), this, SLOT(regServer()));

    if( manApplet->isENT() == false )
    {
        mRegServerBtn->hide();
    }
}

void UserDlg::initialize()
{
    mStatusCombo->addItems( kUserStatus );
    mStatusCombo->setCurrentIndex(1);
}


void UserDlg::regServer()
{
    int ret = 0;
    JRegUserReq     sUserReq;
    JRegUserRsp     sUserRsp;
    char *pReq = NULL;
    char *pRsp = NULL;
    int nStatus = -1;

    memset( &sUserReq, 0x00, sizeof(sUserReq));
    memset( &sUserRsp, 0x00, sizeof(sUserRsp));

    QString strName = mNameText->text();
    QString strSSN = mSSNText->text();
    QString strEmail = mEmailText->text();

    SettingsMgr *mgr = manApplet->settingsMgr();
    QString strToken;

    ret = manApplet->loignRegServer( strToken );
    if( ret != 0 )
    {
        manApplet->warnLog( tr( "Failed to log in to the registration server: %1" ).arg(ret), this );
        return;
    }

    QString strURL;

    if( mgr->REGUse() == false )
    {
        manApplet->warningBox( tr( "There are no REG settings" ), this );
        return;
    }

    strURL = mgr->REGURI();
    strURL += JS_REG_PATH_USER;

    JS_JSON_setRegUserReq( &sUserReq,
                           strName.toStdString().c_str(),
                           strSSN.toStdString().c_str(),
                           strEmail.toStdString().c_str() );

    JS_JSON_encodeRegUserReq( &sUserReq, &pReq );

    ret = JS_HTTP_requestTokenPost( strURL.toStdString().c_str(),
                                   "application/json",
                                   strToken.toStdString().c_str(),
                                   pReq, &nStatus, &pRsp );
    if( ret != 0 )
    {
        manApplet->warnLog( QString( "failed to request HTTP post [%1]" ).arg( ret ), this);
        goto end;
    }

    JS_JSON_decodeRegUserRsp( pRsp, &sUserRsp );

    if( strcasecmp( sUserRsp.pResCode, "0000" ) == 0 )
    {
//        manApplet->mainWindow()->createRightUserList();
        manApplet->clickTreeMenu( CM_ITEM_TYPE_USER );
        manApplet->messageBox( tr( "User registration successful" ), this );
        ret = 0;
    }
    else
    {
        manApplet->warningBox( tr("User registration failed: %1").arg(ret), this );
        ret = -1;
    }

end :
    if( pReq ) JS_free( pReq );
    if( pRsp ) JS_free( pRsp );
    JS_JSON_resetRegUserReq( &sUserReq );
    JS_JSON_resetRegUserRsp( &sUserRsp );

    if( ret == 0 )
    {
        QDialog::accept();
        close();
    }
}
