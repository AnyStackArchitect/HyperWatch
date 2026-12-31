// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Security.AccessControl;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private static byte[] RetireAcl(bool directory)
    {RawSecurityDescriptor sd=new RawSecurityDescriptor(directory?"O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)":"O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)");byte[] b=new byte[sd.BinaryLength];sd.GetBinaryForm(b,0);return b;}
    private static string RetireId(int n){return "12345678:"+n.ToString("x16")+":0123456789abcdef";}
    private sealed class RetirementFixture
    {
        internal readonly PublicationRecoveryCrypto Crypto=new PublicationRecoveryCrypto();internal readonly GatewayCommittedSnapshot Witness;internal readonly GatewayCommittedRecord Record;
        internal readonly GatewayRetirementObservation[] Present=new GatewayRetirementObservation[5],Absent=new GatewayRetirementObservation[5];internal readonly byte[][] Bytes=new byte[5][];internal readonly GatewayRetirementPlan Plan;
        internal RetirementFixture()
        {
            PublicationRecoveryBackend b=new PublicationRecoveryBackend(true);TransitionBackend transition=new TransitionBackend(null);GatewayImportTransition intent=new GatewayImportTransition(transition,Crypto);intent.Preserve();byte[] image=transition.File.ToArray();intent.Dispose();
            b.Image=GatewayImportAttemptPlan.Hash(image);b.Wal=b.Seal(b.Record());Record=WitnessRecord(b);byte[] cipher=Crypto.Protect(Record.Encode(),GatewayCommittedRecord.Entropy(b.Plan.Completed));
            Witness=new GatewayCommittedSnapshot(b.Plan.Completed,b.MainDirectoryId,b.MainId,CommitRootId,CommitFileId,Record.Installation+"."+Record.Operation+".committed",cipher,b.Evidence.Build);
            Bytes[0]=GatewayImportOriginImage.Encode(b.Plan.Original);Bytes[1]=b.Evidence.History;Bytes[2]=b.Evidence.Envelope;Bytes[3]=image;Bytes[4]=b.Wal;
            for(int i=0;i<5;i++){Present[i]=Observe(i,Bytes[i],0,null);Absent[i]=Observe(i,null,2,null);}
            Plan=GatewayRetirementPlan.Derive(Snapshot(0),Crypto);Crypto.Cleared();
        }
        internal GatewayRetirementObservation Observe(int i,byte[] bytes,int error,string[] names)
        {return new GatewayRetirementObservation(i,i==4?PublicationRecoveryBackend.Directory:RetireId(100+i*10),RetireAcl(true),RetireId(101+i*10),RetireAcl(false),0,bytes==null?null:RetireId(102+i*10),bytes==null?null:RetireAcl(false),bytes,error,names??(bytes==null?new string[]{GatewayRetirementFormat.LockName(i)}:new string[]{GatewayRetirementFormat.LockName(i),GatewayRetirementFormat.Name(i,Record)}));}
        internal GatewayRetirementSnapshot Snapshot(int mask){return new GatewayRetirementSnapshot(Witness,Enumerable.Range(0,5).Select(i=>(mask&(1<<i))!=0?Absent[i]:Present[i]).ToArray());}
    }
    private sealed class RetirementBackend : IRetirementRecoveryBackend
    {
        internal GatewayRetirementSnapshot Snapshot;internal byte[] Journal;internal int Calls,FaultAt,CloseFailures,CloseAfterFailures,Captures;internal bool Closed;internal Action Drift;
        internal RetirementBackend(GatewayRetirementSnapshot snapshot,byte[] journal){Snapshot=snapshot;Journal=(byte[])journal.Clone();}
        private void Step(){if(++Calls==FaultAt)throw new IOException("SYNTHETIC-RETIRE");}
        public GatewayRetirementSnapshot Capture(){if(Closed)throw new IOException("CLOSED");Step();if(++Captures==2 && Drift!=null)Drift();return Snapshot;}
        public byte[] ReadJournal(){if(Closed)throw new IOException("CLOSED");Step();return (byte[])Journal.Clone();}
        public void Dispose(){if(Closed)return;Step();if(CloseFailures-->0)throw new IOException("CLOSE");Closed=true;if(CloseAfterFailures-->0)throw new IOException("CLOSE-AFTER");}
    }
    private static bool RetireFails(Action action){try{action();return false;}catch{return true;}}
    private static void RetirementCases()
    {
        RetirementFixture f=new RetirementFixture();byte[] plan=f.Plan.Encode();Check(plan.Length<=4096 && GatewayImportAttemptLog.Equal(plan,GatewayRetirementPlan.Decode(plan).Encode()));Check(!ContainsBytes(plan,f.Witness.Current.Credential) && !ContainsBytes(plan,InitializationKey()));
        string[] widest=f.Record.Fields();widest[5]="S-1-5-21-4294967295-4294967295-4294967295";widest[6]=widest[5]+"-4294967295";widest[22]="ffffffffffffffff";widest[23]="S-1-5-5-4294967295-4294967295";GatewayCommittedRecord widestRecord=new GatewayCommittedRecord(widest,Int64.MaxValue-1,Int64.MaxValue);
        using(MemoryStream input=new MemoryStream(plan))using(BinaryReader r=new BinaryReader(input))using(MemoryStream output=new MemoryStream())using(BinaryWriter w=new BinaryWriter(output))
        {string purpose=GatewayRetirementFormat.Text(r);GatewayRetirementFormat.Bytes(r,4096);byte[] tail=r.ReadBytes((int)(input.Length-input.Position));w.Write(purpose);GatewayRetirementFormat.Bytes(w,widestRecord.Encode());w.Write(tail);w.Flush();byte[] widestPlan=output.ToArray();Check(widestPlan.Length<=4096 && GatewayImportAttemptLog.Equal(widestPlan,GatewayRetirementPlan.Decode(widestPlan).Encode()));}
        Check(RetireFails(delegate{GatewayRetirementPlan.Decode(new byte[4097]);}));Check(RetireFails(delegate{GatewayRetirementPlan.Decode(Join(plan,new byte[]{0}));}));
        for(int n=0;n<plan.Length;n++)Check(RetireFails(delegate{GatewayRetirementPlan.Decode(plan.Take(n).ToArray());}));
        for(int i=0;i<5;i++)
        {
            int slot=i;GatewayRetirementObservation[] missing=(GatewayRetirementObservation[])f.Present.Clone();missing[i]=f.Absent[i];Check(RetireFails(delegate{GatewayRetirementPlan.Derive(new GatewayRetirementSnapshot(f.Witness,missing),f.Crypto);}));
            byte[] changed=(byte[])f.Bytes[i].Clone();changed[0]^=1;GatewayRetirementObservation[] corrupt=(GatewayRetirementObservation[])f.Present.Clone();corrupt[i]=f.Observe(i,changed,0,null);Check(RetireFails(delegate{GatewayRetirementPlan.Derive(new GatewayRetirementSnapshot(f.Witness,corrupt),f.Crypto);}));
            foreach(int error in new int[]{0,3,5,32}){GatewayRetirementObservation unknown=f.Observe(i,null,error,null);Check(RetireFails(delegate{unknown.AssertNamespace(f.Record);}));}
            foreach(string[] names in new string[][]{new string[0],new string[]{"unexpected"},new string[]{GatewayRetirementFormat.LockName(i),GatewayRetirementFormat.LockName(i)}}){GatewayRetirementObservation extra=f.Observe(slot,f.Bytes[slot],0,names);Check(RetireFails(delegate{extra.AssertNamespace(f.Record);}));}
        }
        foreach(string field in new string[]{"root","lock","file","root-acl","lock-acl","file-acl"})
        {
            GatewayRetirementObservation[] leaves=(GatewayRetirementObservation[])f.Present.Clone();RawSecurityDescriptor alternateRoot=new RawSecurityDescriptor("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),alternateFile=new RawSecurityDescriptor("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)");byte[] rootAcl=new byte[alternateRoot.BinaryLength],fileAcl=new byte[alternateFile.BinaryLength];alternateRoot.GetBinaryForm(rootAcl,0);alternateFile.GetBinaryForm(fileAcl,0);
            leaves[0]=new GatewayRetirementObservation(0,field=="root"?RetireId(700):RetireId(100),field=="root-acl"?rootAcl:RetireAcl(true),field=="lock"?RetireId(701):RetireId(101),field=="lock-acl"?fileAcl:RetireAcl(false),0,field=="file"?RetireId(702):RetireId(102),field=="file-acl"?fileAcl:RetireAcl(false),f.Bytes[0],0,new string[]{GatewayRetirementFormat.LockName(0),GatewayRetirementFormat.Name(0,f.Record)});
            GatewayRetirementSnapshot drifted=new GatewayRetirementSnapshot(f.Witness,leaves);Check(RetireFails(delegate{f.Plan.Classify(drifted,0,f.Crypto);}));
        }
        byte[] badAcl=RetireAcl(false);RawSecurityDescriptor foreignAcl=new RawSecurityDescriptor("O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)");badAcl=new byte[foreignAcl.BinaryLength];foreignAcl.GetBinaryForm(badAcl,0);Check(RetireFails(delegate{GatewayRetirementFormat.Acl(badAcl,false);}));
        Check(RetireFails(delegate{new GatewayRetirementObservation(0,RetireId(100),RetireAcl(true),RetireId(101),RetireAcl(false),1,RetireId(102),RetireAcl(false),f.Bytes[0],0,new string[0]);}));
        string[] wrongGeneration=f.Record.Fields();wrongGeneration[20]="99999999-9999-4999-8999-999999999999";GatewayCommittedRecord wrongWitness=new GatewayCommittedRecord(wrongGeneration,f.Record.Revision,f.Record.Generation);
        GatewayCommittedSnapshot generationSnapshot=new GatewayCommittedSnapshot(f.Witness.Current,f.Witness.MainRoot,f.Witness.MainFile,f.Witness.Root,f.Witness.File,f.Witness.Name,f.Crypto.Protect(wrongWitness.Encode(),GatewayCommittedRecord.Entropy(f.Witness.Current)),f.Witness.Build);
        GatewayRetirementObservation[] generationLeaves=(GatewayRetirementObservation[])f.Present.Clone();generationLeaves[2]=f.Observe(2,f.Bytes[2],0,new string[]{GatewayRetirementFormat.LockName(2),GatewayRetirementFormat.Name(2,wrongWitness)});
        Check(RetireFails(delegate{GatewayRetirementPlan.Derive(new GatewayRetirementSnapshot(generationSnapshot,generationLeaves),f.Crypto);}));
        List<byte[]> images=new List<byte[]>();byte[] journal=GatewayRetirementJournal.Begin(f.Plan,f.Witness,f.Crypto);images.Add(journal);
        for(int frame=0;frame<=10;frame++)
        {
            GatewayRetirementJournal parsed=GatewayRetirementJournal.Read(journal,f.Witness,f.Crypto);Check(parsed.Frames==frame && parsed.Plan.Digest==f.Plan.Digest);
            for(int mask=0;mask<32;mask++)
            {
                int done=frame/2;bool before=(frame%2)!=0;int expected=(1<<done)-1;bool allowed=mask==expected || (before && mask==(expected|(1<<done)));
                GatewayRetirementSnapshot snapshot=f.Snapshot(mask);bool failed=RetireFails(delegate{Check(parsed.Plan.Classify(snapshot,parsed.Frames,f.Crypto)=="authenticated-evidence-prefix-hold");});Check(failed!=allowed);
            }
            if(frame<10){journal=GatewayRetirementJournal.Advance(journal,f.Witness,f.Crypto);images.Add(journal);}
        }
        Reject("GW_RETIRE_COMPLETE_HOLD",delegate{GatewayRetirementJournal.Advance(journal,f.Witness,f.Crypto);});
        Dictionary<int,int> boundaries=images.Select((bytes,index)=>new {bytes.Length,index}).ToDictionary(x=>x.Length,x=>x.index);
        for(int n=0;n<=journal.Length;n++)
        {int frames;bool complete=boundaries.TryGetValue(n,out frames);try{GatewayRetirementJournal actual=GatewayRetirementJournal.Read(journal.Take(n).ToArray(),f.Witness,f.Crypto);Check(complete && actual.Frames==frames);}catch(OwnerFailure){Check(!complete);}catch(EndOfStreamException){Check(!complete);}}
        for(int n=0;n<journal.Length;n++){byte[] changed=(byte[])journal.Clone();changed[n]^=1;Check(RetireFails(delegate{GatewayRetirementJournal.Read(changed,f.Witness,f.Crypto);}));}
        Check(RetireFails(delegate{GatewayRetirementJournal.Read(Join(journal,new byte[]{0}),f.Witness,f.Crypto);}));
        // A valid authenticated frame is not interchangeable across positions.
        byte[] first=images[1].Skip(images[0].Length).ToArray();Check(RetireFails(delegate{GatewayRetirementJournal.Read(Join(images[1],first),f.Witness,f.Crypto);}));
        GatewayRetirementSnapshot full=f.Snapshot(31);RetirementBackend good=new RetirementBackend(full,journal);GatewayRetirementRecovery recovery=new GatewayRetirementRecovery(good,f.Crypto);int seals=f.Crypto.Protects;recovery.Recover();Check(recovery.Classification=="authenticated-evidence-prefix-hold" && f.Crypto.Protects==seals);int steps=good.Calls;Reject("GW_RETIRE_USED",recovery.Recover);recovery.Dispose();Check(good.Closed);
        for(int at=1;at<=steps;at++){RetirementBackend b=new RetirementBackend(full,journal){FaultAt=at};GatewayRetirementRecovery r=new GatewayRetirementRecovery(b,f.Crypto);Check(RetireFails(delegate{r.Recover();string ignored=r.Classification;}));b.FaultAt=0;r.Dispose();}
        foreach(bool after in new bool[]{false,true}){RetirementBackend b=new RetirementBackend(full,journal);GatewayRetirementRecovery r=new GatewayRetirementRecovery(b,f.Crypto);r.Recover();if(after)b.CloseAfterFailures=1;else b.CloseFailures=1;Check(RetireFails(r.Dispose));Reject("GW_RETIRE_BLOCKED",delegate{string ignored=r.Classification;});r.Dispose();Check(b.Closed);}
        foreach(string field in new string[]{"main","cipher","build","file","root"})
        {
            GatewayRecord current=f.Witness.Current;if(field=="main")current.Revision++;byte[] cipher=f.Witness.Cipher;if(field=="cipher")cipher[0]^=1;
            GatewayCommittedSnapshot foreign=new GatewayCommittedSnapshot(current,f.Witness.MainRoot,f.Witness.MainFile,field=="root"?RetireId(900):f.Witness.Root,field=="file"?RetireId(901):f.Witness.File,f.Witness.Name,cipher,field=="build"?new GatewayBuildIdentity(current.SourceCommit,current.SourceTree,new string('a',64)):f.Witness.Build);
            Check(RetireFails(delegate{GatewayRetirementJournal.Read(journal,foreign,f.Crypto);}));
        }
        // Cold prefix recovery must never reconstruct deleted original/key data.
        for(int i=0;i<5;i++){GatewayRetirementObservation[] drifted=(GatewayRetirementObservation[])f.Present.Clone();byte[] value=(byte[])f.Bytes[i].Clone();value[0]^=1;drifted[i]=f.Observe(i,value,0,null);GatewayRetirementSnapshot changed=new GatewayRetirementSnapshot(f.Witness,drifted);Check(RetireFails(delegate{f.Plan.Classify(changed,0,f.Crypto);}));}
        foreach(string fault in new string[]{"throw","null","big","wrong"}){PublicationRecoveryCrypto bad=new PublicationRecoveryCrypto(){Fault=fault};RetirementBackend backend=new RetirementBackend(full,journal);GatewayRetirementRecovery r=new GatewayRetirementRecovery(backend,bad);Reject("GW_RETIRE_BLOCKED",r.Recover);r.Dispose();bad.Cleared();}
        RetirementBackend journalDrift=new RetirementBackend(full,journal);journalDrift.Drift=delegate{journalDrift.Journal[journalDrift.Journal.Length-1]^=1;};GatewayRetirementRecovery journalDrifting=new GatewayRetirementRecovery(journalDrift,f.Crypto);Reject("GW_RETIRE_BLOCKED",journalDrifting.Recover);journalDrifting.Dispose();
        RetirementBackend drift=new RetirementBackend(f.Snapshot(0),images[1]);drift.Drift=delegate{drift.Snapshot=f.Snapshot(1);};GatewayRetirementRecovery drifting=new GatewayRetirementRecovery(drift,f.Crypto);Reject("GW_RETIRE_BLOCKED",drifting.Recover);drifting.Dispose();
        f.Crypto.Cleared();
    }
}
