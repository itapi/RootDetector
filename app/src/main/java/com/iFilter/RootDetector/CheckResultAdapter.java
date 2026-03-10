package com.iFilter.RootDetector;

import android.graphics.Color;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ImageView;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.recyclerview.widget.RecyclerView;

import java.util.List;

public class CheckResultAdapter extends RecyclerView.Adapter<CheckResultAdapter.ViewHolder> {

    private final List<CheckResult> results;

    public CheckResultAdapter(List<CheckResult> results) {
        this.results = results;
    }

    @NonNull
    @Override
    public ViewHolder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        View view = LayoutInflater.from(parent.getContext())
                .inflate(R.layout.item_check_result, parent, false);
        return new ViewHolder(view);
    }

    @Override
    public void onBindViewHolder(@NonNull ViewHolder holder, int position) {
        CheckResult result = results.get(position);

        holder.tvCheckName.setText(result.getName());
        holder.tvCategory.setText(result.getCategory() == CheckResult.Category.NATIVE ? "NATIVE" : "JAVA");

        if (result.isDetected()) {
            holder.ivStatus.setImageResource(R.drawable.ic_warning);
            holder.ivStatus.setColorFilter(Color.parseColor("#F44336"));
            holder.tvResult.setText("DETECTED");
            holder.tvResult.setTextColor(Color.parseColor("#F44336"));
        } else {
            holder.ivStatus.setImageResource(R.drawable.ic_check);
            holder.ivStatus.setColorFilter(Color.parseColor("#4CAF50"));
            holder.tvResult.setText("Not Found");
            holder.tvResult.setTextColor(Color.parseColor("#4CAF50"));
        }
    }

    @Override
    public int getItemCount() {
        return results.size();
    }

    static class ViewHolder extends RecyclerView.ViewHolder {
        ImageView ivStatus;
        TextView tvCheckName;
        TextView tvCategory;
        TextView tvResult;

        ViewHolder(@NonNull View itemView) {
            super(itemView);
            ivStatus = itemView.findViewById(R.id.ivStatus);
            tvCheckName = itemView.findViewById(R.id.tvCheckName);
            tvCategory = itemView.findViewById(R.id.tvCategory);
            tvResult = itemView.findViewById(R.id.tvResult);
        }
    }
}
