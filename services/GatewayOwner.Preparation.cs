// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;

namespace HyperWatch.GatewayOwner
{
    internal enum GatewayPreparationKind{CreateOwner,EnableOwner,PrepareProfile}
    internal interface IGatewayPreparationBackend
    {
        void AssertIntent();void CreateOwner();void CheckFreshProfile();void CreateProfile();
        void RecoverCredential();void EnableOwner();void Logon();void MeasureToken();
        void OpenProfileCustody();void CreateConfig();void VerifyProfile();void CloseResources();void PublishResult();
    }
    // Own this object before Run. Every failure permanently closes forward
    // execution; Dispose retries closure only and never repeats a native effect.
    internal sealed class GatewayPreparationOperation:IDisposable
    {
        private readonly object gate=new object();private readonly GatewayPreparationKind kind;private readonly IGatewayPreparationBackend backend;
        private bool used,closed;internal bool Completed{get;private set;}
        internal GatewayPreparationOperation(GatewayPreparationKind operation,IGatewayPreparationBackend platform)
        {if(platform==null || (operation!=GatewayPreparationKind.CreateOwner && operation!=GatewayPreparationKind.EnableOwner && operation!=GatewayPreparationKind.PrepareProfile))throw new OwnerFailure("GW_PREPARATION_ARGUMENT");kind=operation;backend=platform;}
        internal void Run()
        {
            lock(gate)
            {
                if(used || closed)throw new OwnerFailure("GW_PREPARATION_USED");used=true;backend.AssertIntent();
                if(kind==GatewayPreparationKind.CreateOwner)backend.CreateOwner();
                else
                {
                    if(kind==GatewayPreparationKind.PrepareProfile){backend.CheckFreshProfile();backend.CreateProfile();}
                    backend.RecoverCredential();if(kind==GatewayPreparationKind.EnableOwner)backend.EnableOwner();
                    backend.Logon();backend.MeasureToken();
                    if(kind==GatewayPreparationKind.PrepareProfile){backend.OpenProfileCustody();backend.CreateConfig();backend.VerifyProfile();}
                }
                backend.CloseResources();backend.PublishResult();Completed=true;
            }
        }
        public void Dispose(){lock(gate){if(closed)return;used=true;backend.CloseResources();closed=true;}}
    }
}
