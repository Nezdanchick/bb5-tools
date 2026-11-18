/*
 * symbian_defs.h — Native Symbian OS C++ Core Types & Interfaces for bb5uidlaunch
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
typedef int                TBool;
typedef void               TAny;
typedef char16_t           TText16;

const TBool EFalse = 0;
const TBool ETrue = 1;

const TInt KErrNone             = 0;
const TInt KErrNotFound         = -1;
const TInt KErrGeneral          = -2;
const TInt KErrNoMemory         = -4;
const TInt KErrNotSupported     = -5;
const TInt KErrAlreadyExists    = -11;
const TInt KErrPermissionDenied = -21;

enum TOwnerType { EOwnerProcess = 0, EOwnerThread = 1 };

class TDesC16 {
public:
    inline TInt Length() const { return iTypeLength & 0x0FFFFFFF; }
    inline const TText16* Ptr() const { return (const TText16*)(this + 1); }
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

class User {
public:
    static void CommandLine(TDes16& aDes);
    static TInt CommandLineLength();
    static void LeaveIfError(TInt aReason);
    static void Panic(const TDesC16& aCategory, TInt aReason);
    static void Exit(TInt aReason);
};

class RHandleBase {
public:
    void Close();
protected:
    TInt iHandle;
};

class RProcess : public RHandleBase {
public:
    TInt Create(const TDesC16& aFileName, const TDesC16& aCommand, TOwnerType aType = EOwnerProcess);
    void Resume();
};

class RDebug {
public:
    static void Printf(const char* aFmt, ...);
};

#endif /* SYMBIAN_DEFS_H */
