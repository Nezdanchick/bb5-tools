/*
 * symbian_defs.h — Native Symbian OS EKA2 C++ Core Types & Library Interfaces
 * Provides ABI-compatible declarations for euser.dll, efsrv.dll, and ekern.exe.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef SYMBIAN_DEFS_H
#define SYMBIAN_DEFS_H

typedef signed int         TInt;
typedef unsigned int       TUint;
typedef unsigned int       TUint32;
typedef signed int         TInt32;
typedef unsigned short     TUint16;
typedef signed short       TInt16;
typedef unsigned char      TUint8;
typedef signed char        TInt8;
typedef unsigned long long TUint64;
typedef signed long long   TInt64;
#ifndef NULL
#define NULL 0
#endif

typedef int                TBool;
typedef void               TAny;
typedef char16_t           TText16;

#ifndef EXPORT_C
#define EXPORT_C __attribute__((visibility("default")))
#endif
#ifndef IMPORT_C
#define IMPORT_C
#endif

const TBool EFalse = 0;
const TBool ETrue = 1;

const TInt KErrNone             = 0;
const TInt KErrNotFound         = -1;
const TInt KErrGeneral          = -2;
const TInt KErrNoMemory         = -4;
const TInt KErrNotSupported     = -5;
const TInt KErrAlreadyExists    = -11;
const TInt KErrPermissionDenied = -46;

const TInt KConsFullScreen = -1;

struct TSize {
    TInt iWidth;
    TInt iHeight;
    inline TSize() : iWidth(0), iHeight(0) {}
    inline TSize(TInt aW, TInt aH) : iWidth(aW), iHeight(aH) {}
};

struct TVersion {
    TInt8 iMajor;
    TInt8 iMinor;
    TInt16 iBuild;
    inline TVersion() : iMajor(0), iMinor(0), iBuild(0) {}
    inline TVersion(TInt8 aMaj, TInt8 aMin, TInt16 aBld) : iMajor(aMaj), iMinor(aMin), iBuild(aBld) {}
};

class TDesC16 {
public:
    inline TInt Length() const { return iTypeLength & 0x0FFFFFFF; }
    inline const TText16* Ptr() const {
        TUint t = (iTypeLength >> 28) & 0xF;
        if (t == 1) return *reinterpret_cast<const TText16* const*>(reinterpret_cast<const TUint8*>(this) + 4);
        if (t == 2) return *reinterpret_cast<const TText16* const*>(reinterpret_cast<const TUint8*>(this) + 8);
        if (t == 3) return reinterpret_cast<const TText16*>(reinterpret_cast<const TUint8*>(this) + 8);
        if (t == 4) return *reinterpret_cast<const TText16* const*>(reinterpret_cast<const TUint8*>(this) + 4) + 2;
        return reinterpret_cast<const TText16*>(this + 1);
    }
public:
    TUint iTypeLength;
};

class TDes16 : public TDesC16 {
public:
    inline TInt MaxLength() const { return iMaxLength; }
    inline TText16* Ptr() { return (TText16*)(this + 1); }
    inline void SetLength(TInt aLength) {
        iTypeLength = (iTypeLength & 0xF0000000) | (aLength & 0x0FFFFFFF);
    }
public:
    TInt iMaxLength;
};

template <TInt S>
class TBuf16 : public TDes16 {
public:
    inline TBuf16() {
        iTypeLength = (0x30000000) | 0;
        iMaxLength = S;
        iBuf[0] = 0;
    }
    TText16 iBuf[S];
};

template <TInt S>
class TBuf : public TDes16 {
public:
    inline TBuf() {
        iTypeLength = (0x30000000) | 0;
        iMaxLength = S;
        iBuf[0] = 0;
    }
    TText16 iBuf[S];
};

class TPtrC16 : public TDesC16 {
public:
    inline TPtrC16(const TText16* aBuf, TInt aLength) {
        iTypeLength = 0x10000000 | (aLength & 0x0FFFFFFF);
        iPtr = aBuf;
    }
protected:
    const TText16* iPtr;
};

template <class T>
class TRefByValue {
public:
    inline TRefByValue(const T& aRef) : iRef(aRef) {}
    template <class U>
    inline TRefByValue(const U& aU) : iRef(aU.operator const T&()) {}
    operator const T&() const { return iRef; }
    const T& iRef;
};

#define _LIT16(name, s) \
    static const struct { \
        TUint iTypeLength; \
        TText16 iBuf[sizeof(u##s) / sizeof(TText16)]; \
        inline const TDesC16* operator&() const { \
            return reinterpret_cast<const TDesC16*>(this); \
        } \
        inline operator const TDesC16&() const { \
            return *reinterpret_cast<const TDesC16*>(this); \
        } \
        inline const TDesC16& operator()() const { \
            return *reinterpret_cast<const TDesC16*>(this); \
        } \
    } name = { sizeof(u##s) / sizeof(TText16) - 1, u##s }

class TTimeIntervalMicroSeconds32 {
public:
    inline TTimeIntervalMicroSeconds32(TInt aVal) : iInterval(aVal) {}
    inline operator TInt() const { return iInterval; }
    TInt iInterval;
};

enum TExitType { EExitKill = 0, EExitTerminate = 1, EExitPanic = 2, EExitPending = 3 };

class TRequestStatus {
public:
    inline TRequestStatus() : iStatus(0), iFlags(0) {}
    inline TInt Int() const { return iStatus; }
    inline TBool operator==(TInt aVal) const { return iStatus == aVal; }
    TInt iStatus;
    TUint iFlags;
};

class User {
public:
    static TAny* Alloc(TInt aSize);
    static void Free(TAny* aCell);
    static void CommandLine(TDes16& aDes);
    static TInt CommandLineLength();
    static void InfoPrint(const TDesC16& aDes);
    static TInt LoadLogicalDevice(const TDesC16& aName);
    static TInt FreeLogicalDevice(const TDesC16& aName);
    static void After(TTimeIntervalMicroSeconds32 aMicroSeconds);
    static void Beep(TInt aFrequency, TTimeIntervalMicroSeconds32 aDuration);
    static void LeaveIfError(TInt aReason);
    static void Panic(const TDesC16& aCategory, TInt aReason);
    static void Exit(TInt aReason);
    static void WaitForRequest(TRequestStatus& aStatus);
};

class CTrapCleanup {
public:
    static CTrapCleanup* New();
    virtual ~CTrapCleanup();
};

class CConsoleBase {
public:
    virtual ~CConsoleBase();
    virtual void Printf(TRefByValue<const TDesC16> aFmt, ...);
    virtual void SetPos(TInt aX, TInt aY);
};

class Console {
public:
    static CConsoleBase* NewL(const TDesC16& aTitle, TSize aSize);
};

class RHandleBase {
public:
    inline RHandleBase() : iHandle(0) {}
    void Close();
    inline TInt Handle() const { return iHandle; }
    inline void SetHandle(TInt aHandle) { iHandle = aHandle; }
protected:
    TInt iHandle;
};

enum TOwnerType { EOwnerProcess = 0, EOwnerThread = 1 };

class TFindHandleBase {
public:
    TFindHandleBase();
    void Find(const TDesC16& aMatch);
protected:
    TInt iHandle;
    TUint8 iMatchBuf[540];
};

class TFindProcess : public TFindHandleBase {
public:
    inline TFindProcess() : TFindHandleBase() {}
    TInt Next(TBuf<256>& aResult);
};

class RProcess : public RHandleBase {
public:
    inline RProcess() : RHandleBase() {}
    TInt Create(const TDesC16& aFileName, const TDesC16& aCommand, TOwnerType aType = EOwnerProcess);
    TInt Open(const TDesC16& aName, TOwnerType aType = EOwnerProcess);
    void Resume();
    void Kill(TInt aReason);
    TUint32 SecureId() const;
    void Logon(TRequestStatus& aStatus) const;
    TExitType ExitType() const;
    TInt ExitReason() const;
};

class TDesC8;

class RBusLogicalChannel : public RHandleBase {
public:
    inline RBusLogicalChannel() : RHandleBase() {}
    TInt DoCreate(const TDesC16& aDevice, const TVersion& aVer, TInt aUnit,
                  const TDesC16* aParams, const TDesC8* aExtra, TInt aFlags);
    TInt DoControl(TInt aFunction, TAny* a1 = 0, TAny* a2 = 0);
};

class RDebug {
public:
    static void Printf(const char* aFmt, ...);
};

class TDesC8 {
public:
    inline TInt Length() const { return iTypeLength & 0x0FFFFFFF; }
    inline const char* Ptr() const {
        TUint t = (iTypeLength >> 28) & 0xF;
        if (t == 1) return *reinterpret_cast<const char* const*>(reinterpret_cast<const TUint8*>(this) + 4);
        if (t == 2) return *reinterpret_cast<const char* const*>(reinterpret_cast<const TUint8*>(this) + 8);
        if (t == 3) return reinterpret_cast<const char*>(reinterpret_cast<const TUint8*>(this) + 8);
        if (t == 4) return *reinterpret_cast<const char* const*>(reinterpret_cast<const TUint8*>(this) + 4) + 4;
        return reinterpret_cast<const char*>(this + 1);
    }
public:
    TUint iTypeLength;
};

class TDes8 : public TDesC8 {
public:
    inline TInt MaxLength() const { return iMaxLength; }
    inline TUint8* Ptr() { return (TUint8*)(this + 1); }
    inline void SetLength(TInt aLength) {
        iTypeLength = (iTypeLength & 0xF0000000) | (aLength & 0x0FFFFFFF);
    }
public:
    TInt iMaxLength;
};

template <TInt S>
class TBuf8 : public TDes8 {
public:
    inline TBuf8() {
        iTypeLength = 0x30000000 | 0;
        iMaxLength = S;
        iBuf[0] = 0;
    }
    TUint8 iBuf[S];
};

class TPtr8 : public TDes8 {
public:
    inline TPtr8(TUint8* aBuf, TInt aLength, TInt aMaxLength) {
        iTypeLength = 0x20000000 | (aLength & 0x0FFFFFFF);
        iMaxLength = aMaxLength;
        iPtr = aBuf;
    }
protected:
    TUint8* iPtr;
};

class TPtrC8 : public TDesC8 {
public:
    inline TPtrC8(const char* aBuf, TInt aLength) {
        iTypeLength = 0x10000000 | (aLength & 0x0FFFFFFF);
        iPtr = (const TUint8*)aBuf;
    }
    inline TPtrC8(const TUint8* aBuf, TInt aLength) {
        iTypeLength = 0x10000000 | (aLength & 0x0FFFFFFF);
        iPtr = aBuf;
    }
protected:
    const TUint8* iPtr;
};

#define _LIT8(name, s) \
    static const struct { \
        TUint iTypeLength; \
        char iBuf[sizeof(s)]; \
        inline const TDesC8* operator&() const { \
            return reinterpret_cast<const TDesC8*>(this); \
        } \
        inline operator const TDesC8&() const { \
            return *reinterpret_cast<const TDesC8*>(this); \
        } \
        inline const TDesC8& operator()() const { \
            return *reinterpret_cast<const TDesC8*>(this); \
        } \
    } name = { sizeof(s) - 1, s }

class RSessionBase : public RHandleBase {
public:
    inline RSessionBase() : RHandleBase() {}
};

struct TUidType {
    TUint32 iUid[3];
};

class TEntry {
public:
    TEntry();
    TBool IsDir() const;
    TUint iAtt;
    TInt iSize;
    TInt64 iModified;
    TUidType iType;
    struct {
        TUint iTypeLength;
        TText16 iBuf[256];
        inline TInt Length() const { return iTypeLength & 0x0FFFFFFF; }
        inline const TText16* Ptr() const { return iBuf; }
    } iName;
    TUint32 iSizeHigh;
    TUint32 iReserved;
};

class RFs : public RSessionBase {
public:
    inline RFs() : RSessionBase() {}
    TInt Connect(TInt aMessageSlots = 8);
    TInt Delete(const TDesC16& aName);
    TInt RmDir(const TDesC16& aPath);
    TInt SetAtt(const TDesC16& aName, TUint aSetAttMask, TUint aClearAttMask);
};

class RSubSessionBase {
public:
    inline RSubSessionBase() : iSession(), iSubSessionHandle(0) {}
    inline TInt SubSessionHandle() const { return iSubSessionHandle; }
    inline RSessionBase Session() const { return iSession; }
    void CloseSubSession(TInt aFunction);
protected:
    RSessionBase iSession;
    TInt iSubSessionHandle;
};

class RDir : public RSubSessionBase {
public:
    inline RDir() : RSubSessionBase() {}
    TInt Open(RFs& aFs, const TDesC16& aMatchName, TUint anAttMask);
    TInt Read(TEntry& anEntry) const;
    void Close();
};

typedef unsigned long TPhysAddr;
typedef unsigned long TLinAddr;

enum TSeek {
    ESeekStart,
    ESeekCurrent,
    ESeekEnd
};

enum TMappingAttributes {
    EMapAttrSupRo         = 0x01,
    EMapAttrSupRw         = 0x11,
    EMapAttrSupRwx        = 0x111,
    EMapAttrFullyBlocking = 0x0000,
    EMapAttrCachedMax     = 0xFF000,
};

class Kern {
public:
    static void Printf(const char* aFmt, ...);
};

class DThread;
class DProcess;
class DPhysicalDevice;
class HBuf;
class TDes;
class TDesC;
class TDes8;

class DBase {
public:
    inline DBase() {}
    inline virtual ~DBase() {}
};

class DObject : public DBase {
public:
    inline TInt Inc() { return ++iAccessCount; }
    inline TInt Dec() { return --iAccessCount; }

    DObject();
    virtual ~DObject();

    inline TInt Open() { return Inc() ? 0 : -1; }
    inline void CheckedOpen() { (void)Inc(); }

    virtual TInt Close(TAny* aPtr);
    virtual TInt RequestUserHandle(DThread* aThread, TOwnerType aType);
    virtual TInt AddToProcess(DProcess* aProcess);
    virtual void DoAppendName(TDes8& aName);

    TInt SetName(const TDesC8* aName);

public:
    DObject* iOwner;        /* +0x04 */
    TInt iAccessCount;      /* +0x08 (initialized to 1 by DObject::DObject) */
    TUint8 iContainerID;    /* +0x0c */
    TUint8 iProtection;     /* +0x0d */
    TUint8 iObjectFlags;    /* +0x0e */
    TUint8 iNotQLow;        /* +0x0f */
    TInt iReserved;         /* +0x10 */
    HBuf* iName;            /* +0x14 */
    TUint64 iObjectId;      /* +0x18 */
};

class DPlatChunkHw : public DObject {
public:
    static TInt New(DPlatChunkHw*& aChunk, TPhysAddr aPhysAddr, TInt aSize, TUint aAttribs);
    inline TLinAddr LinearAddress() { return iLinAddr; }
    inline TPhysAddr PhysicalAddress() { return iPhysAddr; }
public:
    TPhysAddr iPhysAddr;
    TLinAddr  iLinAddr;
    TInt      iSize;
};

class Epoc {
public:
    static TInt AllocPhysicalRam(TInt aSize, TPhysAddr& aPhysAddr, TInt aAlign);
    static TInt FreePhysicalRam(TPhysAddr aPhysAddr, TInt aSize);
};

class Cache {
public:
    static void IMB_Range(TLinAddr aBase, TUint aLen);
};

class NKern {
public:
    static TInt DisableAllInterrupts();
};

const TUint EFileRead      = 0x00000000;
const TUint EFileShareAny  = 0x00000002;
const TUint EFileStreamTxt = 0x00000100;
const TUint EFileWrite     = 0x00000200;

class RFile : public RSubSessionBase {
public:
    inline RFile() : RSubSessionBase() {}
    TInt Open(RFs& aFs, const TDesC16& aName, TUint aFileMode);
    TInt Create(RFs& aFs, const TDesC16& aName, TUint aFileMode);
    TInt Replace(RFs& aFs, const TDesC16& aName, TUint aFileMode);
    TInt Read(TDes8& aDes) const;
    TInt Size(TInt& aSize) const;
    TInt Seek(TSeek aMode, TInt& aPos) const;
    TInt Write(const TDesC8& aDes);
    TInt Flush();
    void Close();
};

#endif /* SYMBIAN_DEFS_H */
